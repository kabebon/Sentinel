# Sentinel — автоматический DNS Failover для веб-сервиса Kabeba

Sentinel — система отказоустойчивого переключения сайта между двумя серверами (RU1 → RU2) через Cloudflare DNS API с распределённой координацией на etcd.

Проект построен на базе [ddup](https://github.com/ItalyPaleAle/ddup) (форк mrwulf/ddup): переиспользуются проверенные Cloudflare-провайдер, структура конфигурации и уведомления; координационная плоскость (etcd, выборы лидера, конечный автомат, кворум-политики) написана для Sentinel с нуля в `pkg/sentinel`.

Дизайн: [DESIGN.md](DESIGN.md). Аудит кандидатов: [AUDIT.md](AUDIT.md).

## Архитектура

| Узел | Роль | Компоненты |
|---|---|---|
| RU1 | Primary web | сайт + `/health/live`, `/health/ready` |
| RU2 | Standby web | копия сайта + те же health endpoints |
| RU3 | Watchdog A | `sentinel` (проверки) + `etcd` |
| RU4 | Watchdog B | `sentinel` (проверки) + `etcd` |
| RU5 | Witness | `sentinel` (без HTTP-проверок, без Cloudflare токена) + `etcd` |

Ключевые свойства:

- **Кворум 2/3**: без большинства etcd-членов любые DNS-операции запрещены (fail-closed, состояние `NO_QUORUM`).
- **Разделение leader election и health decision**: лидер (etcd `concurrency.Election`) только исполняет; решение о переключении принимается по независимым вердиктам RU3 **и** RU4 с порогами, окном свежести и политикой `no_failover` при рассогласовании.
- **Конечный автомат** на 10 состояний с журналом переходов: `PRIMARY_ACTIVE`, `PRIMARY_DEGRADED`, `FAILOVER_PENDING`, `STANDBY_ACTIVE`, `RECOVERY_PENDING`, `MAINTENANCE`, `MANUAL_OVERRIDE`, `NO_HEALTHY_TARGET`, `NO_QUORUM`, `DNS_UPDATE_ERROR`.
- **Безопасность DNS-операций**: кластерный лок (`concurrency.Mutex`) → повторная проверка лидерства → идемпотентный diff-апдейт (наследие ddup) → верификация чтением через API → публичные DNS-запросы к 1.1.1.1/8.8.8.8. Таймаут/неопределённый результат Cloudflare обрабатывается сверкой факта, а не слепым ретраем.
- **Анти-флаппинг**: порог 3 неудачи, окно восстановления 5 успехов, стабильность failback 300 с, post-switch cooldown 120 с, авто-failback по умолчанию **выключен**.
- **Внешние изменения DNS** обнаруживаются фоновой сверкой (`on_drift: alert` — авто-действия замирают до `/api/reconcile`, либо `adopt`).
- **A + AAAA согласованно**: частичное переключение — критическое событие `aaaa_mismatch` и состояние `DNS_UPDATE_ERROR`.

## Сборка

```bash
make dashboard   # один раз, для встраивания дашборда ddup
go build -o .bin/sentinel ./cmd/sentinel
go build -o .bin/mockcloudflare ./cmd/mockcloudflare
```

## Запуск агента

```bash
export SENTINEL_CONFIG=/etc/sentinel/config.yaml
.bin/sentinel
```

Конфигурация: [config.sample.sentinel.yaml](config.sample.sentinel.yaml). Секреты подставляются переменными окружения `${SENTINEL_CF_API_TOKEN}` и т.п.

Роли: `cluster.role: watchdog` (RU3/RU4) или `witness` (RU5). Cloudflare-токен нужен только watchdog-узлам; witness не получает его и никогда не становится лидером.

## Развёртывание

Полная пошаговая инструкция: [deploy/DEPLOY.md](deploy/DEPLOY.md) — сертификаты etcd, firewall, конфиги по узлам, тестовый прогон на моке, production-переключение и эксплуатация. Компоненты стека: [deploy/docker-compose.yml](deploy/docker-compose.yml) (`etcd` pinned `v3.5.21` + `sentinel`; транспорт — NetBird/WireGuard, сертификаты не нужны; опциональный mTLS-вариант: docker-compose-tls.yml + gen-etcd-certs.sh), переменные — [deploy/.env.example](deploy/.env.example), генератор PKI — [deploy/gen-etcd-certs.sh](deploy/gen-etcd-certs.sh), образ — [Dockerfile.sentinel](Dockerfile.sentinel). Порты: 2379/2380 только между узлами кластера (firewall), 7500 (control API) и 9102 (metrics) — только на localhost.

## Управление (control API)

Bearer-токен (`controlapi.auth_token`); без токена API fail-closed (503). Снаружи — только через reverse proxy.

```
GET  /api/health                # liveness, без токена
GET  /api/status                # состояние, лидер, таргеты, DNS, drift
GET  /api/cluster               # члены etcd, кворум
GET  /api/events?limit=50       # журнал событий
GET  /api/dns?live=true         # последняя верифицированная запись (+ live на лидере)
POST /api/maintenance/enable    # {"reason", "ttl_seconds"}
POST /api/maintenance/disable
POST /api/failover              # {"force": true} — осознанный переключ на неготовый RU2 (аудит)
POST /api/failback
POST /api/auto-failback/enable | disable
POST /api/override              # {"target": "primary"|"standby", "force"}
POST /api/override/clear
POST /api/reconcile             # сверка/восстановление DNS к целевому состоянию
```

Изменяющие вызовы становятся intents в etcd; выполняет их только лидер со всеми проверками безопасности. Rate-limit по умолчанию 1 запрос/5 с.

Встроенный веб-дашборд: `http://127.0.0.1:<порт>/` (та же страница принимает bearer-токен) — статусы таргетов по чекерам, DNS, кластер, журнал событий и кнопки всех команд управления. Наружу открывать только через SSH-туннель или reverse proxy с auth.

## Тестовый мок Cloudflare

```bash
.bin/mockcloudflare --listen 127.0.0.1:8777 --zone testzone
# инъекция сбоев для chaos-тестов:
curl -X POST "http://127.0.0.1:8777/admin/fail?mode=timeout&count=1"
curl -X POST "http://127.0.0.1:8777/admin/partial?on=true"
curl -X POST "http://127.0.0.1:8777/admin/delay?ms=2000"
```

Указатель `cloudflare.api_base_url` в конфиге направляет Sentinel на мок (только для тестов).

## Метрики

Prometheus на `metrics.listen`: `failover_health_check_total`, `failover_health_check_success`, `failover_health_check_duration_seconds`, `failover_target_healthy`, `failover_cluster_quorum`, `failover_leader`, `failover_dns_update_total`, `failover_dns_update_errors_total`, `failover_current_state`, `failover_maintenance_mode`, `failover_last_successful_dns_update_timestamp`.

## Ограничения

- Cloudflare API не даёт fencing-токен: между потерей etcd-сессии и отменой контекста возможен один «хвостовой» запрос старого лидера. Митигируется повторной проверкой лидерства до и внутри лока, лимитом времени операции и идемпотентностью; сценарий J покрыт тестом.
- DNS failover не реплицирует данные приложения. Синхронизация RU2 (БД, файлы, сессии) — отдельная задача эксплуатации, см. DESIGN.md §14.
- Полное переключение пользователей ограничено TTL и кэшами резолверов.
