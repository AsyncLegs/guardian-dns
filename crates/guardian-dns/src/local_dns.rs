use ahash::AHashMap;
use arc_swap::ArcSwap;
use guardian_core::config::LocalDnsRecord;
use hickory_proto::op::{Header, Message, ResponseCode};
use hickory_proto::rr::rdata::{A, AAAA, CNAME};
use hickory_proto::rr::{Name, RData, Record, RecordType};
use serde::{Deserialize, Serialize};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

/// Key for local DNS records lookup.
#[derive(Debug, Clone, Hash, Eq, PartialEq)]
struct RecordKey {
    domain: String,
    record_type: RecordType,
}

/// Stored value for a local record.
#[derive(Debug, Clone)]
struct RecordValue {
    rdata: RData,
    ttl: u32,
}

/// In-memory store for local DNS records.
/// Thread-safe via ArcSwap for lock-free reads on the hot path.
pub struct LocalRecordStore {
    records: ArcSwap<AHashMap<RecordKey, Vec<RecordValue>>>,
}

/// Serializable record for API/TiKV.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DnsRecordEntry {
    pub domain: String,
    pub record_type: String,
    pub value: String,
    pub ttl: u32,
}

impl LocalRecordStore {
    pub fn new() -> Self {
        Self {
            records: ArcSwap::from_pointee(AHashMap::new()),
        }
    }

    /// Load records from config.
    pub fn load_from_config(&self, records: &[LocalDnsRecord]) {
        let mut map: AHashMap<RecordKey, Vec<RecordValue>> = AHashMap::new();
        for rec in records {
            if let Some((key, value)) = parse_record(rec) {
                map.entry(key).or_default().push(value);
            }
        }
        self.records.store(Arc::new(map));
    }

    /// Add a single record at runtime.
    pub fn add(&self, entry: &DnsRecordEntry) -> bool {
        let config_rec = LocalDnsRecord {
            domain: entry.domain.clone(),
            record_type: entry.record_type.clone(),
            value: entry.value.clone(),
            ttl: entry.ttl,
        };
        if let Some((key, value)) = parse_record(&config_rec) {
            let current = self.records.load();
            let mut new_map = (**current).clone();
            new_map.entry(key).or_default().push(value);
            self.records.store(Arc::new(new_map));
            true
        } else {
            false
        }
    }

    /// Remove all records for a domain + type.
    pub fn remove(&self, domain: &str, record_type: &str) -> bool {
        let rt = match record_type.to_uppercase().as_str() {
            "A" => RecordType::A,
            "AAAA" => RecordType::AAAA,
            "CNAME" => RecordType::CNAME,
            _ => return false,
        };
        let key = RecordKey {
            domain: domain.to_lowercase(),
            record_type: rt,
        };
        let current = self.records.load();
        if !current.contains_key(&key) {
            return false;
        }
        let mut new_map = (**current).clone();
        new_map.remove(&key);
        self.records.store(Arc::new(new_map));
        true
    }

    /// List all records.
    pub fn list(&self) -> Vec<DnsRecordEntry> {
        let current = self.records.load();
        let mut entries = Vec::new();
        for (key, values) in current.iter() {
            for val in values {
                entries.push(DnsRecordEntry {
                    domain: key.domain.clone(),
                    record_type: format!("{}", key.record_type),
                    value: rdata_to_string(&val.rdata),
                    ttl: val.ttl,
                });
            }
        }
        entries.sort_by(|a, b| a.domain.cmp(&b.domain));
        entries
    }

    /// Try to answer a DNS query from local records.
    /// Returns Some(response bytes) if we have matching records, None otherwise.
    pub fn lookup(&self, request: &Message) -> Option<Message> {
        let query = request.queries().first()?;
        let domain = query.name().to_string().trim_end_matches('.').to_lowercase();
        let query_type = query.query_type();

        let key = RecordKey {
            domain: domain.clone(),
            record_type: query_type,
        };

        let current = self.records.load();

        // Direct match
        if let Some(values) = current.get(&key) {
            let mut response = Message::new();
            let mut header = Header::response_from_request(request.header());
            header.set_authoritative(true);
            header.set_response_code(ResponseCode::NoError);
            response.set_header(header);
            response.add_query(query.clone());

            for val in values {
                let name = Name::from_ascii(&domain).unwrap_or_else(|_| query.name().clone());
                let record = Record::from_rdata(name, val.ttl, val.rdata.clone());
                response.add_answer(record);
            }
            return Some(response);
        }

        // Check for CNAME records when querying A/AAAA
        if matches!(query_type, RecordType::A | RecordType::AAAA) {
            let cname_key = RecordKey {
                domain: domain.clone(),
                record_type: RecordType::CNAME,
            };
            if let Some(values) = current.get(&cname_key) {
                let mut response = Message::new();
                let mut header = Header::response_from_request(request.header());
                header.set_authoritative(true);
                header.set_response_code(ResponseCode::NoError);
                response.set_header(header);
                response.add_query(query.clone());

                for val in values {
                    let name = Name::from_ascii(&domain).unwrap_or_else(|_| query.name().clone());
                    let record = Record::from_rdata(name, val.ttl, val.rdata.clone());
                    response.add_answer(record);
                }
                return Some(response);
            }
        }

        None
    }
}

fn parse_record(rec: &LocalDnsRecord) -> Option<(RecordKey, RecordValue)> {
    let domain = rec.domain.to_lowercase();
    match rec.record_type.to_uppercase().as_str() {
        "A" => {
            let ip: Ipv4Addr = rec.value.parse().ok()?;
            Some((
                RecordKey { domain, record_type: RecordType::A },
                RecordValue { rdata: RData::A(A(ip)), ttl: rec.ttl },
            ))
        }
        "AAAA" => {
            let ip: Ipv6Addr = rec.value.parse().ok()?;
            Some((
                RecordKey { domain, record_type: RecordType::AAAA },
                RecordValue { rdata: RData::AAAA(AAAA(ip)), ttl: rec.ttl },
            ))
        }
        "CNAME" => {
            let target = Name::from_ascii(&rec.value).ok()?;
            Some((
                RecordKey { domain, record_type: RecordType::CNAME },
                RecordValue { rdata: RData::CNAME(CNAME(target)), ttl: rec.ttl },
            ))
        }
        _ => None,
    }
}

fn rdata_to_string(rdata: &RData) -> String {
    match rdata {
        RData::A(a) => a.0.to_string(),
        RData::AAAA(aaaa) => aaaa.0.to_string(),
        RData::CNAME(cname) => cname.0.to_string(),
        other => format!("{:?}", other),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn make_query(domain: &str, qtype: RecordType) -> Message {
        let mut msg = Message::new();
        msg.set_id(1234);
        msg.set_recursion_desired(true);
        let name = Name::from_ascii(domain).unwrap();
        msg.add_query(hickory_proto::op::Query::query(name, qtype));
        msg
    }

    #[test]
    fn test_local_a_record() {
        let store = LocalRecordStore::new();
        store.load_from_config(&[LocalDnsRecord {
            domain: "myserver.home".into(),
            record_type: "A".into(),
            value: "192.168.1.10".into(),
            ttl: 300,
        }]);

        let query = make_query("myserver.home", RecordType::A);
        let resp = store.lookup(&query).unwrap();
        assert_eq!(resp.answers().len(), 1);
        assert_eq!(resp.response_code(), ResponseCode::NoError);
    }

    #[test]
    fn test_local_aaaa_record() {
        let store = LocalRecordStore::new();
        store.load_from_config(&[LocalDnsRecord {
            domain: "myserver.home".into(),
            record_type: "AAAA".into(),
            value: "::1".into(),
            ttl: 300,
        }]);

        let query = make_query("myserver.home", RecordType::AAAA);
        assert!(store.lookup(&query).is_some());
    }

    #[test]
    fn test_no_match_returns_none() {
        let store = LocalRecordStore::new();
        store.load_from_config(&[LocalDnsRecord {
            domain: "myserver.home".into(),
            record_type: "A".into(),
            value: "192.168.1.10".into(),
            ttl: 300,
        }]);

        let query = make_query("other.home", RecordType::A);
        assert!(store.lookup(&query).is_none());
    }

    #[test]
    fn test_add_and_remove() {
        let store = LocalRecordStore::new();
        assert!(store.add(&DnsRecordEntry {
            domain: "test.local".into(),
            record_type: "A".into(),
            value: "10.0.0.1".into(),
            ttl: 60,
        }));

        let query = make_query("test.local", RecordType::A);
        assert!(store.lookup(&query).is_some());

        assert!(store.remove("test.local", "A"));
        assert!(store.lookup(&query).is_none());
    }

    #[test]
    fn test_list_records() {
        let store = LocalRecordStore::new();
        store.load_from_config(&[
            LocalDnsRecord { domain: "a.local".into(), record_type: "A".into(), value: "1.1.1.1".into(), ttl: 60 },
            LocalDnsRecord { domain: "b.local".into(), record_type: "AAAA".into(), value: "::1".into(), ttl: 120 },
        ]);
        let list = store.list();
        assert_eq!(list.len(), 2);
    }

    #[test]
    fn test_cname_lookup_on_a_query() {
        let store = LocalRecordStore::new();
        store.load_from_config(&[LocalDnsRecord {
            domain: "alias.home".into(),
            record_type: "CNAME".into(),
            value: "real.example.com".into(),
            ttl: 300,
        }]);

        // A query for a CNAME record should return the CNAME
        let query = make_query("alias.home", RecordType::A);
        let resp = store.lookup(&query).unwrap();
        assert_eq!(resp.answers().len(), 1);
    }
}
