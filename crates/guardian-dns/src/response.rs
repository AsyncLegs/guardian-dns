use guardian_core::config::BlockMode;
use hickory_proto::op::{Header, Message, ResponseCode};
use hickory_proto::rr::rdata::{A, AAAA};
use hickory_proto::rr::{RData, Record, RecordType};
use std::net::{Ipv4Addr, Ipv6Addr};

/// Build a block response for a DNS query.
pub fn build_block_response(request: &Message, block_mode: &BlockMode) -> Message {
    let mut response = Message::new();

    let mut header = Header::response_from_request(request.header());
    header.set_authoritative(true);

    match block_mode {
        BlockMode::Nxdomain => {
            header.set_response_code(ResponseCode::NXDomain);
            response.set_header(header);
        }
        BlockMode::Null => {
            header.set_response_code(ResponseCode::NoError);
            response.set_header(header);

            // Add 0.0.0.0 or :: answer depending on query type
            if let Some(query) = request.queries().first() {
                response.add_query(query.clone());

                let name = query.name().clone();
                match query.query_type() {
                    RecordType::A => {
                        let record = Record::from_rdata(
                            name,
                            300,
                            RData::A(A(Ipv4Addr::UNSPECIFIED)),
                        );
                        response.add_answer(record);
                    }
                    RecordType::AAAA => {
                        let record = Record::from_rdata(
                            name,
                            300,
                            RData::AAAA(AAAA(Ipv6Addr::UNSPECIFIED)),
                        );
                        response.add_answer(record);
                    }
                    _ => {
                        // For other types, return empty answer (no error, no records)
                    }
                }
            }
        }
    }

    // Copy the query section
    for query in request.queries() {
        if response.queries().is_empty() {
            response.add_query(query.clone());
        }
    }

    response
}

/// Build a REFUSED response for rate-limited queries.
pub fn build_refused_response(request: &Message) -> Message {
    let mut response = Message::new();
    let mut header = Header::response_from_request(request.header());
    header.set_response_code(ResponseCode::Refused);
    response.set_header(header);
    for query in request.queries() {
        response.add_query(query.clone());
    }
    response
}

/// Build a SERVFAIL response for when upstream resolution fails.
pub fn build_servfail_response(request: &Message) -> Message {
    let mut response = Message::new();
    let mut header = Header::response_from_request(request.header());
    header.set_response_code(ResponseCode::ServFail);
    response.set_header(header);
    for query in request.queries() {
        response.add_query(query.clone());
    }
    response
}
