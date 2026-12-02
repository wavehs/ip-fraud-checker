[![Скачать Node.js 18+](https://img.shields.io/badge/Download-Node.js_18%2B-339933?style=for-the-badge&logo=nodedotjs&logoColor=white)](https://nodejs.org/en/download) [![Скачать IP Fraud CHECKER](https://img.shields.io/badge/%D0%A1%D0%BA%D0%B0%D1%87%D0%B0%D1%82%D1%8C-IP_Fraud_CHECKER-2ea44f?style=for-the-badge&logo=data%3Aimage%2Fsvg%2Bxml%3Bbase64%2CPHN2ZyB4bWxucz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC9zdmciIHZpZXdCb3g9IjAgMCAyNCAyNCI%2BPHBhdGggZmlsbD0iI2ZmZiIgZD0iTTExIDNhMSAxIDAgMCAxIDIgMHY5LjU4NmwzLjI5My0zLjI5M2ExIDEgMCAwIDEgMS40MTQgMS40MTRsLTUgNWExIDEgMCAwIDEtMS40MTQgMGwtNS01YTEgMSAwIDAgMSAxLjQxNC0xLjQxNEwxMSAxMi41ODZWM3pNNCAxOWExIDEgMCAwIDEgMS0xaDE0YTEgMSAwIDEgMSAwIDJINWExIDEgMCAwIDEtMS0xeiIvPjwvc3ZnPg%3D%3D)](https://github.com/wavehs/ip-fraud-checker/releases/latest/download/ip-fraud-checker.zip)

# IP Fraud CHECKER

Локальная утилита для массовой проверки IP одновременно через **IPQualityScore**, **Scamalytics**, **AbuseIPDB**, **proxycheck.io**, **ipapi.is**, **IPHub**, **ipdata** и **GreyNoise Community**: скоры риска, признаки прокси / VPN / Tor / Datacenter, жалобы, гео и провайдер.

Без внешних зависимостей — нужен только Node.js 18+.

## Запуск

Нужен только Node.js 18+ (рекомендуется 20 LTS). Внешних зависимостей нет.

| Платформа | Запуск |
|-----------|--------|
| **macOS** | двойной клик по `Запустить.command` |
| **Windows** | двойной клик по `Запустить.bat` |
| **Linux / терминал** | `./start.sh` |
| **Любая (через npm)** | `npm start` |

После запуска откроется браузер по адресу `http://127.0.0.1:4173`
(если порт занят, приложение возьмёт следующий).

Чтобы не открывать браузер (например, без графического окружения), задайте
переменную окружения `NO_OPEN=1`:

```bash
NO_OPEN=1 npm start
```

## Что можно вставлять

По одной строке, список любой длины (до 500 строк за проверку):

```
8.8.8.8
1.1.1.1
socks5://user:pass@relay.example.com:1080
socks5h://user:pass@relay.example.com:1080
socks4://user:pass@relay.example.com:1080
http://user:pass@relay.example.com:8080
user:pass@relay.example.com:1080
```

Если строка — прокси, приложение сначала подключается через неё к
`api.ipify.org`, узнаёт реальный выходной IP и только потом проверяет его в
IPQualityScore. То есть проверяется именно тот адрес, который увидит сайт,
а не адрес самого шлюза.

Поддерживаются SOCKS5, SOCKS5h, SOCKS4/4a и HTTP-прокси (CONNECT).
Логин и пароль из ссылки передаются автоматически.

## Настройки

Ключи берутся из `.env` либо вводятся в интерфейсе (сохраняются только в этом браузере):

- **IPQualityScore** — `IPQS_API_KEY=...`, строгость `IPQS_STRICTNESS` (0/1/2).
- **Scamalytics** — `SCAMALYTICS_USER=...` и `SCAMALYTICS_API_KEY=...`.
- **AbuseIPDB** — `ABUSEIPDB_API_KEY=...`.
- **proxycheck.io** — `PROXYCHECK_API_KEY=...` (работает и без ключа, до 100 запросов в день).
- **ipapi.is** — `IPAPI_API_KEY=...` (без ключа возвращает базовые данные, с ключом — флаги угроз).
- **IPHub** — `IPHUB_API_KEY=...`.
- **ipdata** — `IPDATA_API_KEY=...`.
- **GreyNoise Community** — `GREYNOISE_API_KEY=...` (работает и без ключа).
- **Потоки** — сколько адресов проверять одновременно.

## Что показывается

- **Скор** — `fraud_score` 0–100 (зелёный → жёлтый → оранжевый → красный).
- **Признаки** — Proxy, VPN (и активный VPN), Tor, Abuse, Bot, Crawler.
- **Гео** — страна и город выхода.
- **Провайдер** — ISP и ASN.
- Клик по строке — детали: организация, тип соединения, часовой пояс,
  скорость злоупотреблений, host, request id, время проверки.
- «Только рискованные» — фильтр по скору ≥ 75 и ошибкам.
- **CSV** — выгрузка всех результатов (Excel‑совместимая, `;`).

## Заметки

- Ключ хранится в `.env` и/или в localStorage браузера и используется только
  для запросов проверки.
- Ошибки (недоступный прокси, неверный пароль, лимит или кредиты IPQS)
  показываются прямо в строке результата.
- `.env` и `.gitignore` уже готовы; ключ из чата стоит перевыпустить.
