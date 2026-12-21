# Sprint 6 — Native-client configurator (DONE)

- `/api/clients` CRUD + config download (`wg-quick` / Amnezia with AWG params /
  MikroTik RouterOS v7) + QR PNG (`go-qrcode`, `no-store`) + clients panel in
  the UI + `-client-subnet` flag.
- Clients are static-address tunnel peers (`/32`), NOT mesh members: the
  gateway originates the whole client subnet as one prefix, cryptokey routing
  splits clients; registry persisted in bbolt.

Acceptance PASSED on the lab rig: `scripts/acceptance-client.sh` (rendered config
→ Alpine client pings gateway, exit through the mesh, gateway LAN).
