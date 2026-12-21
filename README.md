# 🔗 MPLink

**Статус: MVP / v1.0 + Sprint 8 завершён.** Спринты 1–8 пройдены (Foundation,
Pairing + UI, AmneziaWG, Mesh Router Engine, Hardening, Native-client
configurator, Multi-protocol links, управление линками + маршруты клиентов +
exit-прокси); далее Sprint 9 (аудит безопасности). Спецификация, правила
разработки и текущее состояние — в [AGENTS.md](AGENTS.md), спринты — в
[docs/sprints/](docs/sprints/).

MPLink — Multi-Protocol P2P Mesh & VPN Gateway. Минималистичный VPN/mesh-шлюз на Go:
один статический бинарь + встроенный SPA + образ на Alpine. Без внешних БД,
брокеров и роутинг-демонов.

## ✨ Возможности (на текущей стадии)

- Туннели WireGuard и AmneziaWG (AWG) через ядерные модули `wireguard` / `amneziawg`
  (пользовательский AWG — `amneziawg-go`); одновременно WG и AWG на одной ноде:
  отдельное устройство на каждый mesh-линк (протокол выбирается при пейринге),
  адреса /32 выделяются из собственного /24-слайса `-link-pool` (по умолчанию
  `10.200.0.0/16`); кастомные UDP-порты (`listen_port`) для линков и клиентов
- Пейринг токенами `MESH1-<base64url(JSON)>` через REST: `POST /api/pair/generate`,
  `POST /api/pair/apply` (протокол, link-id, AWG-параметры и порт устройства)
- Встроенный SPA (`embed` + `net/http`): панель Devices, список пиров с
  proto-бейджами, формы пейринга с выбором протокола и порта, mesh-линки и
  topology с протоколами, маршруты, идентичность ноды с цветовой темой от имени
- Mesh Router Engine: distance-vector по префиксам (`seqno` + метрика
  `ewma_rtt_us + hops*10000`), split horizon, expire маршрутов, graceful-stop
  withdrawal (INF-ретракции), синхронизация FIB как netlink-diff
  (RouteAdd/RouteDel); обмен таблицами поверх туннелей по HTTP; транзит
  через per-neighbor IPIP-туннели (cryptokey routing пропускает чужие
  внутренние адреса)
- Bearer-авторизация API и `/metrics` (один админ-токен `-admin-token` /
  `MPLINK_ADMIN_TOKEN`; UI login overlay; mesh-транспорт шлёт тот же токен);
  `/metrics` в Prometheus text format; topology view (SVG-звезда с
  именами/ролями соседей)
- Конфигуратор нативных клиентов: `/api/clients` CRUD, выбор протокола клиента
  (`proto`: primary-устройство или выделенное per-protocol клиентское устройство),
  скачивание конфигов wg-quick / Amnezia (с AWG-параметрами) / MikroTik RouterOS v7,
  QR PNG для мобильного импорта; `-client-subnet`; клиенты — статичные пиры /32
  (не участники mesh), реестр и ключи устройств в bbolt, восстановление пиров
  при старте; опциональный явный список маршрутов (`routes`) для `AllowedIPs`
  клиента (чекбоксы по префиксам mesh + свободные CIDR)
- Корневой multi-stage Dockerfile (Alpine 3.20, образ 17 MB) и
  `docker-compose.yml` с 3 нодами + one-shot пейринг
- Состояние — в bbolt (в каталоге из `-state`); HTTP, embedding, JSON — stdlib
- Бэкап/восстановление ноды: `GET /api/backup` и `POST /api/backup` (identity,
  устройства, клиенты одним JSON за admin-токеном; `?force=1` для перезаписи
  непустой ноды) + панель Node backup в UI
- Ре-девайс тесты скипаются без root/CAP_NET_ADMIN: `go test ./...` зелёный без прав

## 🛠 Тулчейн и зависимости

- **Go ≥ 1.26**, везде `CGO_ENABLED=0`; без cgo и `unsafe`
- `awgctrl-go` — **форк** в `third_party/awgctrl-go` (replace в go.mod): upstream
  v1.3.2 говорит только протокол AWG 2.0, а модуль ядра 3.x — v3. Подробности:
  `third_party/awgctrl-go/FORK.md`
- `vishvananda/netlink` — интерфейсы и FIB; `bbolt` — только состояние;
  `skip2/go-qrcode` — QR PNG для импорта конфигов в мобильные приложения
  (pure Go, без транзитивных зависимостей)
- Новые зависимости — только с обоснованием (почему stdlib не достаточно)

Создание интерфейсов — `netlink.LinkAdd` (`netlink.Wireguard{}` / `GenericLink{LinkType:
"amneziawg"}`); для работы нужны root или `CAP_NET_ADMIN`.

## 🚀 Сборка и запуск

```bash
go build ./cmd/node && ./node \
  -iface mpl0 -state ./state -listen-port 51820 \
  -proto awg -node-name alpha
```

Флаги: `-iface` (имя устройства), `-state` (каталог состояния, создаётся автоматически),
`-listen-port`, `-proto wg|awg`, `-node-name`, `-tunnel-addr`, `-api-listen`,
`-mesh` / `-mesh-interval`, `-advertise-prefix` (роль gateway), `-exit-node`,
`-admin-token` (Bearer-авторизация API, по умолчанию из `MPLINK_ADMIN_TOKEN`;
пусто = dev-режим), `-client-subnet` (подсеть нативных клиентов), `-link-pool`
(пул /32-адресов линков, по умолчанию `10.200.0.0/16`), плюс
`-peer-pubkey` / `-peer-allowed-ip` для статического пира.

Web UI слушает на `:8080` (порты 18080–18085 используются в стейдже).

### Приёмка

```bash
sh scripts/acceptance-pairing.sh          # WG: два контейнера спариваются, туннель пингуется
PROTO=awg sh scripts/acceptance-pairing.sh  # AWG (Linux, модуль amneziawg 3.x)
sh scripts/acceptance-compose.sh          # 3-нодный стек: a достаёт LAN c через b
sh scripts/acceptance-client.sh           # нативный клиент по сгенерированному конфигу
```

Стейдж (docker-compose: entry + ромб из 4 нод + exit, UI на 18080–18085) —
`deploy/stage/`: `pair.sh` (спека `LINKS="entry:mid1:awg:52901 entry:mid2:wg ..."`
— протокол и опциональный порт на каждый линк), `verify.sh` (маршруты + ping),
`verify-exit.sh` (выход через exit-ноду + mtr). Для AWG-линков на хосте нужен
модуль `amneziawg`.

### Удалённая нода (готовый образ)

Образ `yaroslavgreen/mplink:0.2.1` (тег релиза `v0.2.1`, ~18 МБ, `linux/amd64`;
диагностика линков и NAT-пейринг без белого IP).
Готовая тестовая сеть из 3 нод (`entry` с прокси → `mid` → `exit`) на
кастомных портах — `deploy/chain/` ([инструкция](deploy/chain/README.md)).
Готовый compose для чистой ноды на VPS с белым IP — `deploy/node/`:

```bash
cd deploy/node
cp .env.example .env   # задать MPLINK_ADMIN_TOKEN, NODE_NAME, TUNNEL_ADDR=10.10.0.7/24
docker compose up -d
ssh -L 8080:127.0.0.1:8080 root@<белый-IP>   # UI: http://127.0.0.1:8080
```

В фаерволе VPS открыты UDP `51820` и `51821–51840` (авто-порты линков берутся выше
`WG_PORT`; кастомный `listen_port` вне диапазона публикуется в `ports` отдельно).
Для `PROTO=awg` на хосте нужен модуль `amneziawg` 3.x; для транзита mesh — модуль `ipip`.

Подключение к локальному стейджу (на примере `mid1`):
1. На VPS: **Generate pairing token** → endpoint `<белый-IP>:51820`, протокол `wg` → скопировать токен.
2. На `http://127.0.0.1:18081`: **Apply pairing token** → вставить токен и указать
   *This node's public endpoint* (`mplink-stage-mid1:51820`) → скопировать **answer token**.
3. На VPS: применить answer token. Так как `mplink-stage-mid1` с VPS не резолвится,
   нода сохранит пира **без endpoint** (покажет пояснение) и будет ждать входящего
   handshake от `mid1` — инициатором выступает стейдж-нода, белый IP на стейдже не нужен.
4. Важно: стейдж-ноды (кроме `exit`) удаляют default route. Чтобы `mid1` достал
   белый IP VPS, добавьте маршрут до него через шлюз docker-бриджа или пересоздайте
   стейдж с `HOST_LAN=<белый-IP>/32`.

Публикация образа (после `docker login -u yaroslavgreen`):
`docker push yaroslavgreen/mplink:0.1.1 && docker push yaroslavgreen/mplink:latest`.

## 🧪 Тесты

```bash
go build ./... && go vet ./... && test -z "$(gofmt -l .)" && go test ./...
```

Интерфейсы и мок-тесты — до реализаций; root-гейтед тесты (`TestWGDriverRoot`,
`TestAWGDriverRoot`) скипаются без привилегий. На машине без Go (Windows) — те же
проверки в Docker, команда в AGENTS.md.

## 🗺 Дорожная карта

Спецификации и история спринтов — в [docs/sprints/](docs/sprints/).
Дорожная карта v1.0 и Sprint 7 **закрыты** (приёмка Sprint 7:
`scripts/acceptance-multilink.sh` на лабораторном стенде).

**Sprint 8 — завершён:**
- Управление линками: удаление, редактирование endpoint пира, смена своего
  `listen_port` / протокола `wg↔awg` с перевыпуском токена.
- Явный список маршрутов при создании клиента (`POST /api/clients` + UI).
- Опциональный SOCKS5 / HTTP-CONNECT прокси с выходом через выбранную exit-ноду
  (`GET`/`PUT /api/proxy` + панель в UI).

**Sprint 9 — запланирован:** полноценный аудит безопасности и тесты
(таймауты и rate-limit HTTP-сервера, срок жизни pairing-токенов, fuzzing,
`govulncheck`, `-race`, hardening контейнера).

Бэклог:
- Переключатель «отвечать на ICMP/traceroute» в GUI (для диагностики mtr);
  сейчас ответы ядра включены всегда
- Клиенты: полный туннель через exit с чужого шлюза, редактирование endpoint,
  истечение/ротация ключей

## 📄 Статус и лицензия

Проект **приватный**. MVP достигнут (дорожная карта v1.0 закрыта), но API и
форматы пока могут меняться без предупреждения, для продакшена не готов.
Лицензия на данный момент не выбрана — правила использования кода определяются
владельцем репозитория.

## 🤖 О происхождении кода

Код написан с помощью ИИ (генерация и доработка — ассистент), автором идеи,
архитектуры и тестирования является владелец проекта: архитектура спроектирована
и проверена вручную, ИИ используется как исполнитель.

Практические следствия:

- Код проходит ручную проверку, `vet`, `gofmt` и тесты, но **может содержать ошибки** —
  прогоняйте приёмочные сценарии на своей среде до полагания на результат.
- Проект предоставляется «как есть», **без гарантий**.
