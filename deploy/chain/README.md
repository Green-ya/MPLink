# Тестовая сеть из 3 нод: entry (прокси) → mid → exit

Готовый стек на образе `yaroslavgreen/mplink:0.2.0` с кастомными UDP-портами
(без `51820`). Одна нода-файл раскладывается на три хоста через compose-профили.

## Порты по умолчанию

| Нода | Primary UDP | Линки UDP | Web UI (localhost) | Прокси (localhost) |
| --- | --- | --- | --- | --- |
| `entry` | `39100` | `39101–39119` | `8080` | `11080` |
| `mid` | `39200` | `39201–39219` | `8081` | — |
| `exit` | `39300` | `39301–39319` | `8082` | — |

Откройте в фаерволе каждого VPS соответствующие UDP-порты (и TCP `22` для SSH).
Web UI и прокси наружу не публикуются — доступ через SSH-туннель.

## Развёртывание на трёх хостах

1. На каждом хосте скопируйте `docker-compose.yml`, `pair.sh`, `.env.example` → `.env`
   и задайте одинаковый `MPLINK_ADMIN_TOKEN`, `PROTO=awg` (или `wg`).
2. Запустите нужный профиль:
   ```sh
   docker compose --profile exit up -d     # на хосте exit
   docker compose --profile mid up -d      # на хосте mid
   docker compose --profile entry up -d    # на хосте entry
   ```
3. Поднимите SSH-туннели к UI нод с машины администратора:
   ```sh
   ssh -L 8080:127.0.0.1:8080 root@<entry-ip>   # + ещё один туннель для прокси: -L 11080:127.0.0.1:11080
   ssh -L 8081:127.0.0.1:8080 root@<mid-ip>
   ssh -L 8082:127.0.0.1:8080 root@<exit-ip>
   ```
4. Спарьте `entry ↔ mid ↔ exit` одной командой:
   ```sh
   MPLINK_ADMIN_TOKEN=... PROTO=awg sh pair.sh <entry-ip> <mid-ip> <exit-ip>
   ```
   (Либо вручную через формы Generate/Apply в UI.)
5. Подождите ~20–30 секунд сходимости mesh, затем включите прокси на `entry`
   (UI → **Exit proxy** → Enable, выбрать `exit`, задать пароль) или через API:
   ```sh
   curl -X PUT -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
     -d '{"enabled":true,"listen":"0.0.0.0:1080","exit_node_id":"","username":"user","password":"pass"}' \
     http://127.0.0.1:8080/api/proxy
   ```
   При пустом `exit_node_id` выбирается лучший exit; для фиксации конкретной ноды
   укажите её `node_id` из `GET /api/proxy`.
6. Проверка выхода в интернет через `exit`:
   ```sh
   curl -x socks5h://user:pass@127.0.0.1:11080 https://ifconfig.me
   curl -x http://user:pass@127.0.0.1:11080 https://ifconfig.me
   ```

## Нода за NAT (без белого IP)

Передайте `nat` вместо IP такой ноды в `pair.sh` (v0.2.1+):
```sh
MPLINK_ADMIN_TOKEN=... sh pair.sh 127.0.0.1 nat 127.0.0.1   # mid без белого IP
```
Либо в UI: при вводе токена отметьте **No public IP (behind NAT)** — нода
выдаст answer-токен без endpoint, и публичная сторона будет ждать входящего
handshake от NAT-ноды. Не забудьте пробросить UDP-порт линка через NAT
(или инициируйте соединение с NAT-ноды).

## Диагностика «линк down»

В UI под панелью **Devices** нажмите **Run diagnostics** (или `GET /api/diagnostics`):
- `sent N bytes to ..., received 0` — UDP-пакеты не доходят до пира или ответы
  режутся по пути. Проверьте фаервол ОС (`ufw`/`firewalld`) и облачный
  Security Group на **обоих** хостах для диапазонов `39101-39119`,
  `39201-39219`, `39301-39319`, а также что endpoint в пире указывает на
  реальный белый IP и опубликованный Docker UDP-порт.
- `mesh probe failed: ... HTTP 401` — туннель работает, но `MPLINK_ADMIN_TOKEN`
  на нодах различается. Токен должен быть одинаковым на всей mesh-сети.
- `listen port mismatch` — нода пересоздана с новым `*_WG_PORT` на старом
  volume; primary-устройство сохранило старый порт (на линки не влияет).

## Все три ноды на одном хосте

```sh
docker compose --profile entry --profile mid --profile exit up -d
MPLINK_ADMIN_TOKEN=... sh pair.sh 127.0.0.1 127.0.0.1 127.0.0.1
```
