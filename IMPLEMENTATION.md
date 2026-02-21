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

### Конфігурація

Типова конфігурація використовує порт **5353** (не 53), щоб не потребувати прав root під час розробки. Налаштовується через `config/default.toml` або змінні середовища з префіксом `GUARDIAN__`.

### Підтримка форматів файлів

Парсер блоклістів обробляє:
- Формат hosts-файлу: `0.0.0.0 domain` або `127.0.0.1 domain`
- Простий список доменів: один домен на рядок
- Коментарі: рядки, що починаються з `#`, або інлайнові `# коментар` після домену
- Автоматично пропускає записи localhost

### Тестування

5 юніт-тестів у `guardian-filter`:
- `test_parse_hosts_format` — парсинг hosts-файлу
- `test_parse_domain_list` — парсинг простого списку доменів
- `test_subdomain_matching` — блокування батьківського домену
- `test_engine_block` — фільтр блокує домени зі списку
- `test_engine_allow` — фільтр пропускає домени, яких немає у списку

### Ручна перевірка

```bash
# Запуск сервера (з директорії guardian-dns/)
cargo run

# Тест дозволеного домену (має повернути реальну IP)
dig @127.0.0.1 -p 5353 example.com

# Тест заблокованого домену (має повернути 0.0.0.0)
dig @127.0.0.1 -p 5353 ads.example.com

# Тест блокування піддоменів
dig @127.0.0.1 -p 5353 sub.doubleclick.net

# Тест TCP
dig @127.0.0.1 -p 5353 +tcp example.com
```

---

## Фаза 2 — Gravity, Store, gRPC API

### Що було зроблено

Три нові крейти: `guardian-gravity` (завантаження та парсинг блоклістів), `guardian-store` (TiKV-сховище), `guardian-api` (gRPC-сервер для повного керування системою). Protobuf-визначення у `proto/guardian/guardian.proto`.

### Архітектурні рішення

**GravityService як фоновий tokio-таск**: Запускається разом з UDP/TCP-слухачами через `tokio::try_join!`. При старті одразу завантажує блоклісти (локальний файл + remote джерела), потім оновлює за розкладом (`tokio::time::interval`, за замовчуванням 24 години). Помилки окремих джерел логуються, але не зупиняють весь процес оновлення.

**Три формати парсингу**: Hosts (`0.0.0.0 domain`), plain domain list, ABP-фільтри (`||domain^`). ABP-парсер витягує лише доменні правила, ігнорує element hiding, URL-патерни та regex. Підтримка виключень (`@@||domain^`). Автодетект формату за першими 20 рядками.

**TiKV як опціональне сховище**: `GuardianStore` — обгортка навколо `tikv_client::RawClient`. Prefix-based ключі (`guardian:config:*`, `guardian:sources:*`, `guardian:blocklist:*`, `guardian:querylog:*`, `guardian:allowlist:*`, `guardian:denylist:*`). Якщо TiKV недоступний — сервер працює без персистентності (graceful fallback).

**gRPC API через tonic**: Повний `GuardianService` з 17 RPC-методами: статус, метрики, керування джерелами блоклістів, конфігурація, allowlist/denylist, журнал запитів, кеш. Методи, що потребують TiKV, повертають `UNAVAILABLE` якщо store не підключений. Protobuf компілюється через `tonic-build` + `protoc`.

**DnsServer::new() став async**: Через підключення до TiKV при ініціалізації.

### Структура крейтів

| Крейт | Призначення |
|-------|-------------|
| `guardian-core` | Конфігурація (TOML + env), типи, помилки. Додано: `BlocklistSource`, `SourceFormat`, `StoreConfig`, `ApiConfig` |
| `guardian-filter` | `BlocklistStore`, `FilterEngine`, парсер блоклістів (незмінений) |
| `guardian-gravity` | **Новий.** Парсери (hosts, domains, ABP), HTTP-завантажувач (`reqwest`), `GravityService` (fetch → parse → merge → swap) |
| `guardian-store` | **Новий.** `GuardianStore` (TiKV RawClient), репозиторії для blocklist, config, metrics, query log, allowlist, denylist |
| `guardian-api` | **Новий.** gRPC-сервер (`tonic`), `GuardianServiceImpl` — повне керування системою |
| `guardian-metrics` | `DnsCounters`, `CounterSnapshot` |
| `guardian-dns` | UDP/TCP, `QueryHandler`, `ResponseCache`, `UpstreamResolver`. Тепер запускає gravity + gRPC як додаткові таски |

### Конфігурація (нові секції)

```toml
[blocklist]
file = "config/blocklist.txt"
refresh_interval_secs = 86400

[[blocklist.sources]]
name = "StevenBlack"
url = "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts"
format = "hosts"

[store]
enabled = false
pd_endpoints = ["127.0.0.1:2379"]

[api]
enabled = true
listen = "0.0.0.0:50051"
```

### Тестування

25 тестів загалом:
- 5 у `guardian-filter` (Фаза 1, незмінені)
- 20 у `guardian-gravity`:
  - `parser::hosts` — 5 тестів (hosts-формат, localhost, коментарі, регістр, ігнорування plain)
  - `parser::domain_list` — 5 тестів (базові домени, інлайн-коментарі, без крапки, регістр)
  - `parser::abp` — 7 тестів (блокування, виключення, опції, коментарі, element hiding, шляхи, без `^`)
  - `parser::mod` — 3 тести (автодетект hosts, ABP, domains)

### gRPC перевірка

```bash
# Запуск сервера
cargo run

# Статус
grpcurl -plaintext localhost:50051 guardian.GuardianService/GetStatus

# Метрики
grpcurl -plaintext localhost:50051 guardian.GuardianService/GetMetrics

# Конфігурація
grpcurl -plaintext localhost:50051 guardian.GuardianService/GetConfig

# Кеш
grpcurl -plaintext localhost:50051 guardian.GuardianService/GetCacheStats
grpcurl -plaintext localhost:50051 guardian.GuardianService/FlushCache
```

### Що далі (Фаза 3)

- `guardian-web`: веб-дашборд (Leptos або Dioxus)
- DoT/DoH підтримка через `hickory-server`
- Інтеграція allowlist/denylist у `FilterEngine::decide()`
- Логування DNS-запитів у TiKV з QueryHandler
- Метрики Prometheus endpoint

---

## Ключові залежності та версії

| Залежність | Версія | Використання |
|------------|--------|--------------|
| `hickory-proto` | 0.25 | Парсинг/серіалізація DNS-повідомлень |
| `hickory-resolver` | 0.25 | (зарезервовано для наступних фаз) |
| `tokio` | 1.x | Асинхронний рантайм |
| `arc-swap` | 1.x | Lock-free читання блоклісту |
| `ahash` | 0.8 | Швидкий hash set для блоклісту |
| `dashmap` | 6.x | Конкурентний кеш відповідей |
| `config` | 0.14 | Завантаження конфігурації з TOML + змінних середовища |
| `tracing` | 0.1 | Структуроване логування |
| `thiserror` / `anyhow` | 2.x / 1.x | Обробка помилок |
| `reqwest` | 0.12 | HTTP(S)-завантаження блоклістів (rustls-tls) |
| `tikv-client` | 0.4 | Клієнт для TiKV (RawClient) |
| `tonic` | 0.10 | gRPC-сервер |
| `prost` | 0.12 | Protobuf серіалізація |
