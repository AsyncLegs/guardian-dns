# Guardian-DNS: Нотатки з імплементації

## Фаза 1 — Базовий DNS-сервер (MVP)

### Що було зроблено

Робочий DNS-сервер, який блокує домени зі списку у локальному файлі та перенаправляє всі інші запити до upstream-резолверів (Cloudflare 1.1.1.1, Google 8.8.8.8).

### Архітектурні рішення

**Raw UDP/TCP замість Authority trait з hickory-server**: Фаза 1 використовує `UdpSocket` / `TcpListener` з ручним парсингом DNS-повідомлень через `hickory-proto`. Це дає повний контроль над конвеєром обробки запитів (кеш → фільтр → upstream) без необхідності вписуватись у абстракцію `Authority` з `hickory-server`. Крейт `hickory-server` залишається як залежність для наступних фаз (DoT/DoH), але поки не використовується.

**Простий UDP-based upstream-резолвер**: `UpstreamResolver` надсилає сирі DNS-байти до upstream-серверів по UDP. Це дозволяє уникнути складності повного резолвера `hickory-resolver` на етапі Фази 1. Резолвер послідовно перебирає кожен upstream-сервер з таймаутом 5 секунд на спробу.

**ArcSwap для швидкого доступу до блоклісту**: `BlocklistStore` обгортає `ArcSwap<AHashSet<String>>`, забезпечуючи lock-free читання на шляху DNS-запиту. Метод `is_blocked()` спочатку робить точний збіг, потім обходить батьківські домени для блокування піддоменів (напр., `sub.ads.example.com` блокується, якщо `ads.example.com` є в наборі).

**DashMap для кешу відповідей**: `ResponseCache` використовує `DashMap` з TTL для кожного запису. Ключі кешу — це кортежі `(domain, query_type)`. TTL витягується з секції відповідей DNS-повідомлення; за замовчуванням — 300 секунд.

**Формування блокувальної відповіді**: Використовується конструювання повідомлень через `hickory-proto`. У режимі `null` повертає `0.0.0.0` (A) або `::` (AAAA) з TTL 300 секунд. У режимі `nxdomain` повертає код відповіді NXDOMAIN.

**Патчинг Transaction ID для кешованих відповідей**: Кешовані відповіді зберігаються з оригінальними байтами Transaction ID. При видачі з кешу перші 2 байти (DNS Transaction ID) замінюються на ID нового запиту.

### Структура крейтів

| Крейт | Призначення |
|-------|-------------|
| `guardian-core` | Завантаження конфігурації (TOML + змінні середовища), спільні типи (`FilterDecision`, `QueryContext`, `QueryType`), типи помилок |
| `guardian-filter` | `BlocklistStore` (ArcSwap + AHashSet), `FilterEngine` (конвеєр прийняття рішень), парсер файлів блоклістів (формат hosts + список доменів) |
| `guardian-metrics` | `DnsCounters` — атомарні u64 лічильники для загальних/заблокованих/кешованих/перенаправлених запитів |
| `guardian-dns` | UDP/TCP слухачі, `QueryHandler` (оркестратор конвеєра), `ResponseCache` (DashMap), `UpstreamResolver`, генератор блокувальних відповідей |

---

## Фаза 2 — Gravity, Store, gRPC API

### Що було зроблено

Три нові крейти: `guardian-gravity` (завантаження та парсинг блоклістів), `guardian-store` (TiKV-сховище), `guardian-api` (gRPC-сервер для повного керування системою). Protobuf-визначення у `proto/guardian/guardian.proto`.

### Архітектурні рішення

**GravityService як фоновий tokio-таск**: Запускається разом з UDP/TCP-слухачами через `tokio::try_join!`. При старті одразу завантажує блоклісти (локальний файл + remote джерела), потім оновлює за розкладом (`tokio::time::interval`, за замовчуванням 24 години). Помилки окремих джерел логуються, але не зупиняють весь процес оновлення.

**Три формати парсингу**: Hosts (`0.0.0.0 domain`), plain domain list, ABP-фільтри (`||domain^`). ABP-парсер витягує лише доменні правила, ігнорує element hiding, URL-патерни та regex. Підтримка виключень (`@@||domain^`). Автодетект формату за першими 20 рядками.

**TiKV як опціональне сховище**: `GuardianStore` — обгортка навколо `tikv_client::RawClient`. Prefix-based ключі (`guardian:config:*`, `guardian:sources:*`, `guardian:blocklist:*`, `guardian:querylog:*`, `guardian:allowlist:*`, `guardian:denylist:*`). Якщо TiKV недоступний — сервер працює без персистентності (graceful fallback).

**gRPC API через tonic**: `GuardianService` з 24 RPC-методами: статус, метрики, керування джерелами блоклістів, конфігурація, allowlist/denylist, журнал запитів, кеш, local DNS records, conditional forwarding, regex patterns, analytics.

---

## Фаза 3 — Розширені можливості

### Query Log Retention

Фонова задача в `eviction_task` (кожні 10 хв) викликає `cleanup_query_log()`:
- Обчислює cutoff nanos на основі `querylog_retention_hours` (за замовчуванням: 720 = 30 днів)
- Сканує `guardian:querylog:` prefix, видаляє записи з ключем < cutoff
- Ключі впорядковані за timestamp (zero-padded nanos), тому ітерація зупиняється рано

### Regex Filtering

`RegexSet` — новий тип для зберігання скомпільованих regex-патернів:
- `ArcSwap<Vec<(String, Regex)>>` — lock-free доступ
- Методи: `add()` (валідує regex), `remove()`, `matches()`, `list()`, `len()`
- Інтегрований в `FilterEngine.decide()` pipeline

Pipeline фільтрації:
1. Allowlist exact match → `Allowlisted`
2. Allow-regex match → `Allowlisted`
3. Denylist exact match → `Blocked`
4. Deny-regex match → `Blocked`
5. Blocklist lookup → `Blocked`
6. Default → `Allowed`

Regex-патерни зберігаються в TiKV (`guardian:deny_regex:*`, `guardian:allow_regex:*`) та завантажуються при старті.

### CNAME Cloaking Detection

Якщо увімкнено (`cname_cloaking.enabled = true`), QueryHandler перевіряє CNAME-записи у відповіді upstream. Якщо CNAME target знаходиться в blocklist — запит блокується.

### Local DNS Records

`LocalRecordStore` — in-memory сховище для локальних DNS-записів (A, AAAA, CNAME). Зберігаються в TiKV та завантажуються при старті. Мають пріоритет над upstream.

### Conditional Forwarding

`ConditionalForwarder` — маршрутизація DNS-запитів по суфіксу домену до інших серверів. Наприклад, `*.local` → `192.168.1.1:53`.

---

## Фаза 4 — Leptos CSR + gRPC-Web Dashboard

### Архітектурне рішення

**Замінили raw HTML/JS dashboard на Leptos CSR app з gRPC-Web комунікацією.**

**Причини:**
- Type safety — proto-generated client в Rust/WASM, без ручного JSON парсингу
- Єдиний API — gRPC обслуговує і CLI, і веб-дашборд
- Повне управління — всі CRUD операції доступні через той самий gRPC API

### Архітектура

```
Browser (Leptos WASM) ──gRPC-Web──> tonic server (port 50051)
          ↑                              ↓
    static files             GuardianServiceImpl
    from port 8080
```

- `tonic-web` middleware + CORS на API сервері для gRPC-Web
- `tonic-web-wasm-client` у фронтенді для gRPC з браузера
- `rust-embed` у guardian-web вбудовує збілджені файли фронтенду
- SPA fallback: невідомі шляхи → index.html (Leptos Router обробляє роутинг)

### Чому окремий проект (не в workspace)

Frontend (`frontend/`) компілюється для `wasm32-unknown-unknown`. Cargo workspace вимагає однаковий target для всіх members. Frontend використовує `tonic 0.12 + prost 0.13` (відрізняється від backend `tonic 0.10 + prost 0.12`) — wire protocol сумісний.

### gRPC-Web Layer

```rust
Server::builder()
    .accept_http1(true)        // gRPC-Web використовує HTTP/1.1
    .layer(CorsLayer::new()    // CORS для cross-origin запитів з браузера
        .allow_origin(Any)
        .allow_headers(Any)
        .allow_methods(Any)
        .expose_headers(["grpc-status", "grpc-message"]))
    .layer(GrpcWebLayer::new()) // Конвертує gRPC-Web framing ↔ gRPC
    .add_service(server)
```

Прозоро для існуючих native gRPC клієнтів (guardian-ctl). Обидва протоколи працюють на одному порті.

### Сторінки дашборду

| Сторінка | Шлях | gRPC методи |
|----------|------|-------------|
| Dashboard | `/` | GetStatus, GetMetrics |
| Lists | `/lists` | ListAllowlist, AddToAllowlist, RemoveFromAllowlist, ListDenylist, ... |
| Regex | `/regex` | ListDenyRegex, AddDenyRegex, RemoveDenyRegex, ListAllowRegex, ... |
| Local DNS | `/local-dns` | ListLocalRecords, AddLocalRecord, RemoveLocalRecord |
| Forwarding | `/forwarding` | ListForwardingRules, AddForwardingRule, RemoveForwardingRule |
| Queries | `/queries` | GetQueryLog |
| Analytics | `/analytics` | GetAnalytics |
| Blocklist | `/blocklist` | ListSources, AddSource, RemoveSource, ForceUpdate |
| Config | `/config` | GetConfig, SetBlockMode, SetUpstream |
| Cache | `/cache` | GetCacheStats, FlushCache |

### Build Process

```bash
# Frontend (WASM)
cd frontend && trunk build --release
# Backend (embeds frontend/dist/ через rust-embed)
cd .. && cargo build --release
```

Docker: двостадійна збірка — спочатку frontend (trunk + wasm32), потім backend.

---

## Ключові залежності та версії

### Backend (workspace)

| Залежність | Версія | Використання |
|------------|--------|--------------|
| `hickory-proto` | 0.25 | Парсинг/серіалізація DNS |
| `tokio` | 1.x | Асинхронний рантайм |
| `arc-swap` | 1.x | Lock-free hot path |
| `ahash` | 0.8 | Швидкий hash set |
| `dashmap` | 6.x | Конкурентний кеш |
| `tikv-client` | 0.4 | TiKV persistence |
| `tonic` | 0.10 | gRPC server |
| `tonic-web` | 0.10 | gRPC-Web middleware |
| `prost` | 0.12 | Protobuf |
| `regex` | 1.x | Regex filtering |
| `rust-embed` | 8.x | Вбудовування static files |
| `tower-http` | 0.4 | CORS middleware |

### Frontend (WASM)

| Залежність | Версія | Використання |
|------------|--------|--------------|
| `leptos` | 0.7 | UI framework (CSR) |
| `leptos_router` | 0.7 | Client-side routing |
| `tonic` | 0.12 | Proto codegen (no transport) |
| `prost` | 0.13 | Protobuf |
| `tonic-web-wasm-client` | 0.6 | gRPC-Web from browser |
| `gloo-timers` | 0.3 | Timer utilities for WASM |

---

## Фаза 5 — DHCP Hostname Resolution, Dashboard UI Polish, Integration Tests, Prometheus Metrics Enrichment

### Prometheus Metrics Enrichment

**Query Latency Histogram**: `DnsCounters` розширений 9-bucket гістограмою (100μs → 500ms → +Inf). `observe_latency()` викликається після кожного `handle_query()`. Prometheus endpoint виводить стандартний `guardian_dns_query_duration_seconds` histogram.

**Per-Upstream Metrics**: `UpstreamResolver` тепер трекає `queries`, `errors`, `latency_sum`, `latency_count` для кожного сервера через `DashMap<String, AtomicUpstreamStats>`. Дані доступні через `get_stats()` та виводяться в Prometheus як `guardian_dns_upstream_queries_total{server="..."}`.

**Query Type Distribution**: `DnsCounters.query_types` — `DashMap<String, AtomicU64>`. Handler викликає `inc_query_type()` після парсингу. Prometheus: `guardian_dns_queries_by_type{type="A"}`.

**Avg Latency в gRPC**: `MetricsResponse.avg_latency_ms` обчислюється з `latency_sum / latency_count`. Dashboard показує нову MetricCard "Avg Latency".

### Client Name Resolution

**ClientNameResolver** (`client_names.rs`): Трирівнева система — static mappings (ArcSwap) → PTR cache (DashMap, 1 год TTL) → fallback IP string. `resolve_sync()` — неблокуючий для hot path.

**gRPC API**: 3 нових RPC — `ListClientNames`, `AddClientName`, `RemoveClientName`. `QueryLogEntry` отримав `client_name` field (field 6). `ClientCount` отримав `name` field (field 3).

**CLI**: `guardian-ctl client-names list|add|remove` subcommand.

**Frontend**: Query Log показує client_name поруч з IP (якщо доступний). Analytics Top Clients відображає ім'я.

### Dashboard UI Polish

**CSS Variables + Theming**: Всі hardcoded кольори замінені на `var(--...)`. Дві теми: `theme-dark` (default) та `theme-light`. ThemeToggle зберігає вибір в localStorage.

**Toast Notifications**: Глобальний `ToastSignal` через `provide_context`. `show_toast(msg, kind)` — auto-dismiss через 3 сек. Замінив `set_msg` у blocklist, config, cache.

**Active Navigation**: `<a>` замінені на `<A>` (Leptos Router) — автоматичний `aria-current="page"` для active route.

**Responsive Layout**: Media query `@media (max-width: 768px)` — stacked header, single-column grid, зменшений font-size таблиць.

**Loading States**: `LoadingSpinner` component з pulse-анімацією. Показується поки перший fetch не повернувся на Dashboard, Query Log, Analytics.

### Integration Tests

**Cache tests** (4): insert_and_get, expired_entry, evict_expired, len.

**Handler pipeline tests** (7): blocked_domain_null_mode, blocked_domain_nxdomain_mode, allowed_domain_forwarded, allowlist_overrides_blocklist, cache_hit, local_dns_priority, denylist_blocks. Використовують mock UDP upstream сервер.

**Filter engine tests** (4 нових): subdomain_blocked, deny_regex_blocks, allow_regex_overrides_blocklist, allow_regex_overrides_deny_regex.

**gRPC integration tests** (9): get_status, get_metrics, allowlist_crud, denylist_crud, deny_regex_crud, local_records_crud, forwarding_rules_crud, cache_flush, block_mode_change. Запускають реальний tonic сервер на `127.0.0.1:0`.

**Загальна кількість тестів**: 75 (26 dns + 18 filter + 20 gravity + 2 metrics + 9 gRPC integration).

---

## Відомі обмеження / gotchas

1. **TiKV scan limit**: Максимум 10240 записів за один scan. Використання `u32::MAX` призводить до тихих помилок.
2. **Frontend tonic version**: Frontend використовує tonic 0.12 (не 0.10 як backend), тому що `tonic-web-wasm-client 0.6` потребує http 1.0 types. Wire protocol сумісний.
3. **gRPC-Web CORS**: Обов'язково expose `grpc-status` та `grpc-message` headers — без цього браузер не бачить gRPC помилки.
4. **SPA fallback**: guardian-web повертає index.html для будь-якого невідомого шляху, щоб Leptos Router працював коректно.

---

## Порти

| Порт | Сервіс |
|------|--------|
| 5353/udp+tcp | DNS |
| 50051 | gRPC API + gRPC-Web |
| 8080 | Web dashboard (static files) |
| 9153 | Prometheus metrics |
| 853 | DNS over TLS |
| 443 | DNS over HTTPS |
