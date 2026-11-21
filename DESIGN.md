# Sentinel — проект архитектуры (Фаза 2 ТЗ)

Дата: 2026-11-21
Основа: форк mrwulf/ddup (см. AUDIT.md). Статус: **проект, ждёт подтверждения оператора до реализации.**

## 1. Цели и не-цели

Цель — доступность сайта (HTTP/HTTPS по публичному маршруту) при отказе RU1, переключение на RU2 через Cloudflare DNS.

Не-цели (по ТЗ §1): VLESS/Xray/REALITY/Hysteria2/TUIC/VPN/NetBird как транспорт пользовательского трафика не проверяются и не строятся. DNS failover не является механизмом репликации данных (§11 решается отдельно, см. §14).

## 2. Топология

| Узел | Роль | Компоненты Sentinel | Cloudflare creds | etcd member |
|---|---|---|---|---|
| RU1 | Primary web | `/health/live`, `/health/ready` endpoints (на стороне приложения сайта) | нет | нет |
| RU2 | Standby web | те же + актуальная копия сервиса | нет | нет |
| RU3 | Watchdog A | sentinel-agent (health checks), control API | нет | **да** |
| RU4 | Watchdog B | sentinel-agent (health checks) | нет | **да** |
| RU5 | Witness | sentinel-agent (без HTTP-проверок) | нет | **да** |

- RU3/RU4/RU5 — полноценные члены etcd-кластера (кворум 2/3). RU5 участвует в консенсусе, не выполняет HTTP-проверки и не имеет Cloudflare credentials (§3.2, §7.1 ТЗ).
- Health checks RU3/RU4 идут **по публичному IP с публичного маршрута**, не через NetBird (§4.1).
- etcd слушает только в приватной сети (NetBird) + firewall по портам 2379/2380 на peer-IP (§15).
- Право на DNS-операцию имеет только текущий лидер; Cloudflare API Token хранится только на RU3 и RU4 (лидеры возможны только среди держателей токена; RU5 через конфиг исключается из кандидатуры лидера для DNS-операций).

## 3. Компоненты процесса sentinel-agent

```
cmd/sentinel
├── config          — YAML-конфиг (наследник config ddup) + валидация
├── healthcheck     — проверка targets RU1/RU2 (расширенный checker ddup)
│     └── результаты → etcd: /sentinel/health/{target}/{checker} (lease TTL)
├── coordination    — etcd clientv3: Session, Election (лидер), Mutex (сериализация DNS-операций)
├── decision        — health decision: консенсус RU3+RU4, свежесть, пороги, maintenance, override
├── state           — конечный автомат §5, журнал переходов в etcd + JSON-лог
├── dnsops          — Cloudflare: чтение, идемпотентное обновление A/AAAA (переносится из ddup pkg/dns),
│     верификация после update, публичные DNS-проверки, детект внешних изменений
├── controlapi      — HTTP API §13 (bearer-token auth, bind 127.0.0.1)
├── notify          — уведомления (webhook/telegram из ddup) + события §12, дедупликация/cooldown
└── metrics         — Prometheus-метрики §14
```

Удалению подлежит: `pkg/leader/kube.go` и зависимость `k8s.io/client-go` (после переноса нужного в `pkg/leader` интерфейс `Elector` сохраняется — все тесты через `fakeElector` остаются).

## 4. Модель данных etcd (префикс /sentinel/<cluster-id>/)

| Ключ | Значение | TTL/lease |
|---|---|---|
| `leader` | через `concurrency.Election` (ключ сессии) | session TTL 15s |
| `health/<target>/<checker-id>` | JSON: ok, http_status, latency_ms, tls_ok, error, ts | lease 15s (протухание = «результат устарел») |
| `state` | JSON: текущее состояние FSM, with переходами | нет |
| `state/history/<n>` | JSON перехода: from, to, reason, initiator, ts, evidence | нет |
| `maintenance` | JSON: enabled, reason, initiator, expires_at | опц. lease = TTL maintenance |
| `override` | JSON: target (ru1/ru2/auto), initiator, reason | нет |
| `autofailback` | `"enabled"/"disabled"` (default disabled) | нет |
| `dns/last` | JSON: последняя применённая конфигурация записей (A/AAAA, record IDs, proxied, ttl) | нет |
| `events/<seq>` | журнал событий для уведомлений и API | нет |
| `lock/dns-update` | `concurrency.Mutex` — сериализация DNS-операций | session |

Все записи таймстемпов — UTC. Свежесть health-результата: `now - ts <= freshness_window` (конфиг, стартово 15s) **и** lease жив.

## 5. Leader election (A) и health decision (B) — разделение по §3.3

**A. Leader election** — `etcd clientv3/concurrency.Election`:
- каждый агент с ролью, допускающей DNS-операции (ru3, ru4), участвует в выборах; session TTL 15s;
- лидер в обязательном порядке проверяется **повторно непосредственно перед каждой DNS-операцией** (`election.Leader() == me` И сессия жива) — §6.2 п.1,4;
- потеря сессии/лидерства → немедленный локальный запрет DNS-операций, включая уже запущенную (контекст операции отменяется при `OnResign`/потере сессии);
- все узлы видят текущего лидера, TTL сессии, кворум (endpoint status) — через control API.

**B. Health decision** — выполняется лидером (для атомарности), но **на основе независимых результатов** RU3 и RU4 из etcd, а не собственного мнения:
- RU1 считается DOWN ⇔ оба checker'а (ru3, ru4) сообщили ≥ `failure_threshold` (3) неудач подряд в пределах `freshness_window`, нет maintenance, нет override;
- рассогласование (один ok, другой fail) → **failover запрещён**, состояние PRIMARY_DEGRADED, уведомление оператору (§4.5);
- RU2 считается READY ⇔ оба checker'а подтвердили `/health/ready` 200 в пределах окна;
- если RU1 DOWN и RU2 не READY → NO_HEALTHY_TARGET, DNS не трогается, критическое уведомление (§4.6);
- witness RU5 **не** участвует в health-голосовании (честная документация, §4.5); возможность третьего независимого HTTP-checker'а — конфигом (`checkers: {enabled: [ru3, ru4, ru5]}`) на будущее.

## 6. Конечный автомат (§5 ТЗ)

Состояния: `PRIMARY_ACTIVE`, `PRIMARY_DEGRADED`, `FAILOVER_PENDING`, `STANDBY_ACTIVE`, `RECOVERY_PENDING`, `MAINTENANCE`, `MANUAL_OVERRIDE`, `NO_HEALTHY_TARGET`, `NO_QUORUM`, `DNS_UPDATE_ERROR`.

Ключевые переходы (полная таблица — в коде FSM и docs; здесь основной каркас):

| From | Event | To |
|---|---|---|
| PRIMARY_ACTIVE | 1–2 неудачи у обоих checker'ов | PRIMARY_DEGRADED |
| PRIMARY_DEGRADED | 3 неудачи у обоих, RU2 ready, нет maintenance | FAILOVER_PENDING |
| PRIMARY_DEGRADED | рассогласование checker'ов | PRIMARY_DEGRADED (stay) + уведомление |
| FAILOVER_PENDING | DNS update верифицирован | STANDBY_ACTIVE |
| FAILOVER_PENDING | RU2 перестал быть ready | NO_HEALTHY_TARGET |
| FAILOVER_PENDING | ошибка DNS-операции после ретраев | DNS_UPDATE_ERROR |
| любой | включён maintenance | MAINTENANCE (предыдущее состояние сохраняется в `state`) |
| MAINTENANCE | TTL истёк / ручное выключение + перепроверка | предыдущее состояние (не авто-переключение!) |
| любой (кроме MANUAL) | рулевой failover/failback | MANUAL_OVERRIDE |
| STANDBY_ACTIVE | RU1 стабилен ≥ recovery_stability_seconds (300), все проверки ok | RECOVERY_PENDING |
| RECOVERY_PENDING | auto_failback=on и все условия | FAILOVER_PENDING (на RU1) |
| RECOVERY_PENDING | auto_failback=off | STANDBY_ACTIVE (stay) + периодическое уведомление |
| любой | потеря etcd кворума | NO_QUORUM (DNS-операции запрещены; при восстановлении кворума — перепроверка фактического DNS через reconcile) |
| NO_HEALTHY_TARGET | любой target стал ready | соотв. состояние + reconcile |

Каждый переход: причина, timestamp, инициатор, снимок результатов проверок → `state/history` + JSON-лог. Анти-флаппинг: после успешного переключения — `post_switch_cooldown` (стартово 120s), в течение которого авто-переключения назад запрещены (§5 «не допускать циклического переключения»).

## 7. Алгоритм DNS-операции (§7.3, §6.2)

```
acquire lock/dns-update (etcd Mutex, timeout 10s)
→ verify leadership (Election.Leader()==me, session alive)          # §6.2 п.1,4
→ verify quorum (2/3 живых etcd-члена) и отсутствие maintenance/override-запрета
→ verify target readiness по свежим health-результатам              # §7.3 п.4
→ read A/AAAA (и CNAME-конфликт) из Cloudflare                      # п.1
→ compare с ожидаемым: если уже целевые — идемпотентный успех (external-drift check)
→ update A; если manage_aaaa и IPv6 целевого известен — update AAAA  # п.5,6
→ re-read через API, сверить                                         # п.7,8
→ публичные DNS-запросы к >=2 резолверам (1.1.1.1, 8.8.8.8) с ожиданием учёта TTL  # п.9
→ записать итог в dns/last + events + журнал                         # п.10
→ release lock (в defer)
```

- Частичное переключение (A ок, AAAA нет) → состояние DNS_UPDATE_ERROR + **критическое** уведомление, автоматический ретрай только после reconcile (§7.3 ТЗ).
- Timeout/неопределённый результат Cloudflare (сценарий H): операция **не** считается ни успешной, ни неуспешной → re-read через API → сверка → решение (успех / ограниченный ретрай с backoff ≤3 попыток / DNS_UPDATE_ERROR + уведомление). Слепых повторов нет.
- Cloudflare API: ретраи только на 429/5xx/сетевые с экспоненциальным backoff (старт 1s, макс 3 попытки на запрос), идемпотентность обеспечивает сравнение текущего состояния (переносится из ddup `UpdateRecords`).
- Внешние изменения DNS (§7.5): фоновая сверка каждые `reconcile_interval` (стартово 60s); политика `on_drift: alert` (по умолчанию, безопасная — сообщить и ждать подтверждения оператором) или `adopt` (принять как новое желаемое). В MANUAL_OVERRIDE авто-reconcile не перезаписывает.
- Режим записи (DNS-only/Proxied) **наследуется от существующей записи и не меняется автоматически** (§7.2).
- Документированное ограничение (§6.2 ТЗ): Cloudflare API не предоставляет fencing token; между потерей сессии etcd и моментом отмены контекста запроса возможен один «хвостовой» запрос старого лидера. Митигируется: короткий контекст операции (лимит 10s), идемпотентность (повторная запись того же целевого состояния безвредна), post-factum reconcile новым лидером. Сценарий J — обязательный тест (§17.3 №23, §16 сценарий J).

## 8. Failback (§8), Maintenance (§9), Ручное управление (§10)

- **Failback**: RU1 healthy непрерывно ≥300s + все проверки ok + RU2 жив + нет maintenance + нет запрета failback + кворум + операция под лидером. `auto_failback: false` по умолчанию → уведомление и ожидание ручного подтверждения.
- **Maintenance**: ключ `maintenance` в etcd; блокирует авто-failover и авто-failback; мониторинг продолжается; TTL с автозавершением; истечение TTL → перепроверка и возврат в обычный режим **без** авто-действий (§9).
- **Ручное управление**: ручной failover/failback требует подтверждения готовности цели; `--force` (отдельный флаг с явным текстом подтверждения) разрешает unhealthy-цель с записью в аудит. Ручные операции не обходят quorum/lock — сериализация общая.

## 9. Control API (§13) и безопасность

- Endpoints: `GET /api/status`, `/api/cluster`, `/api/health`, `/api/events`, `/api/dns`; `POST /api/maintenance/enable|disable`, `/api/failover`, `/api/failback`, `/api/auto-failback/enable|disable`, `/api/reconcile`.
- Auth: bearer-token (из файла/env, `!file`-механизм go-kit уже есть), постоянные заголовки `X-Requested-By` (CSRF), rate-limit на изменяющие операции (1 req/5s), bind `127.0.0.1:7401` по умолчанию; наружу — только через reverse proxy с auth/TLS (документация).
- Аудит: каждая изменяющая операция → `events` + JSON-лог (кто, когда, что, результат).

## 10. Уведомления (§12)

Формат Telegram из ddup (go-kit webhook). События — полный список §12 ТЗ (degraded, down, standby down, failover start/success/fail, A/AAAA mismatch, recovered, recovery period, failback, maintenance on/off, quorum lost, leader changed, non-leader DNS attempt, external drift, both down). Дедупликация: событие с тем же `dedup-key` не повторяется чаще `cooldown` (стартово 60s); критические — без подавления повторов, но с rate-limit.

## 11. Метрики (§14)

`failover_health_check_total`, `failover_health_check_success`, `failover_health_check_duration_seconds`, `failover_target_healthy{target}`, `failover_cluster_quorum`, `failover_leader` (info-метрика), `failover_dns_update_total`, `failover_dns_update_errors_total`, `failover_current_state` (info), `failover_maintenance_mode`, `failover_last_successful_dns_update_timestamp`.

## 12. Конфигурация (§19)

Наследует YAML ddup; новые секции — по структуре из ТЗ §19 (cluster/members/quorum, targets, health, failover, maintenance, cloudflare{manage_a, manage_aaaa, proxy_mode: preserve_existing, ttl}, notifications). Секреты — только через `!file`/`!envfile`, в Git не попадают. Значения по умолчанию — из таблицы §4.4 ТЗ (interval 5s — здесь у ddup 30s, меняем дефолт; timeout 3s; failure_threshold 3; recovery_threshold 5; freshness 15s; stability 300s). Изменение параметров — через конфиг + SIGHUP/hot-reload части полей (пороги/интервалы) без пересборки (§4.4).

## 13. Развёртывание (§18)

- `docker-compose.yml` на RU3/RU4/RU5: `sentinel-agent` + `etcd` (pinned: `ghcr.io/.../sentinel:<ver>`, `quay.io/coreos/etcd:v3.5.x`), отдельная сеть, volumes для etcd data, `restart: unless-stopped`, healthchecks контейнеров.
- `.env.example` (без секретов), секреты через docker secrets/файлы.
- Firewall: 2379/2380 только между RU3/RU4/RU5 (NetBird IPs); 7401 — localhost.
- Инструкции: установка, инициализация кластера (etcd initial-cluster), замена упавшего члена, бэкап состояния (snapshot etcd), обновление/откат (§18, §20.11-12).

## 14. Зона RU2 (§11 ТЗ) — границы ответственности Sentinel

Sentinel гарантирует: переключение DNS только на проверенно-готовый RU2 и честное состояние readiness. Вне кода Sentinel (операционная работа, фиксируется в документации и плане): репликация файлов/БД/Redis, сессии, сертификаты, cron — с определением RPO/RTO. Требование single-writer БД при разделении — отдельная задача, без неё readiness RU2 не должен включать «запись в БД» или БД должна работать в схеме, исключающей конфликтующие записи. **Открытый вопрос оператору** (см. §17).

## 15. Соответствие отказным сценариям (§16 ТЗ)

| Сценарий | Поведение Sentinel |
|---|---|
| A: RU1 выключен | RU3+RU4 фиксируют → RU2 ready → кворум есть → лидер переключает → верификация → STANDBY_ACTIVE |
| B: RU1 отвечает, backend 503 | `/health/ready` 503 → неуспешная проверка → как A |
| C: оба недоступны | NO_HEALTHY_TARGET, DNS не меняется, критическое уведомление |
| D: RU3 потерял etcd | не лидер → операций нет; RU4 при кворуме (2/3: ru4+ru5) продолжает |
| E: RU3+RU4 потеряли RU5 | кворум у каждого только 1/3 → NO_QUORUM, DNS запрещён, последнее состояние сохранено |
| F: checker'ы не согласны | failover запрещён, PRIMARY_DEGRADED, уведомление |
| G: CF API недоступен | ограниченные ретраи с backoff, перед повтором re-read, потом DNS_UPDATE_ERROR + уведомление |
| H: timeout CF | re-read → сверка → успех/ретрай; параллельные конфликтующие операции исключены (lock) |
| I: RU1 восстановился | RECOVERY_PENDING, 300s стабильности, failback не мгновенный; в maintenance запрещён |
| J: старый лидер шлёт запрос | повторная проверка лидерства перед отправкой + отмена контекста при потере; операции сериализованы; результат сверяется; тест обязателен |

## 16. План тестирования (§17 ТЗ)

- Unit: FSM (все переходы + пограничные: ровно порог, истечение lease, устаревшие результаты), decision (пороги, рассогласование, maintenance, override), dnsops (идемпотентность, частичное A/AAAA, drift, retry/backoff, timeout-then-reconcile), config validation, auth. База: сохранить и прогнать 198 существующих тестов ddup.
- Integration (docker-compose test-стенд): 3×etcd + 2 фейковых веб-сервера + **mock Cloudflare API** (по контракту v4, включая error/timeout-режимы) + локальный резолвер. Полный сценарий §17.2 из 10 шагов.
- Негативные: таблица §17.3 — все 30 сценариев, каждому — имя теста и фактический результат в отчёте.
- Chaos: остановка каждого etcd-члена, блокировка портов, потеря связи checker↔RU1 (по одному и обоим), таймаут/задержка ответов mock CF, kill процесса во время DNS-update (воспроизведение сценария J), одновременный рестарт участников — на mock API, не на боевой зоне.
- Performance: длительный прогон (≥24h) с контролем CPU/RAM/утечек/роста очередей.

## 17. Открытые вопросы оператору (блокируют Фазу 3 по отдельным пунктам, не по всей)

1. Реальные адреса/домены: публичные IP RU1/RU2, домен сайта, IPv6 (AAAA) у RU1/RU2 есть?
2. Текущий режим записи: DNS-only или Proxied (оранжевое облако)? При Proxied проверки RU3/RU4 всё равно идут по IP, но публичная верификация после переключения иначе.
3. Стек сайта на RU1/RU2 (nginx/backend/БД/Redis?) — для `/health/ready` и стратегии RU2-репликации (§11). Готовы ли вы предоставить/описать его, или readiness-профиль делаем по умолчанию (live+ready на основе готового HTTP)?
4. Telegram: токен бота и chat_id для уведомлений.
5. Доступ RU3/RU4/RU5: ОС, Docker, свободные ресурсы, взаимная связность (NetBird IPs) — для etcd.
6. Control API: наружу вообще нужен? (можно оставить только по SSH/локально).

## 18. Порядок работы после подтверждения

Фаза 3: скелет `pkg/coordination`+`pkg/state`+`pkg/decision` на mock Cloudflare → прототип переключения на стенде (Этап 2 ТЗ) → dnsops-надстройка → control API/notify/metrics → тесты §17 → отчёт. Production Cloudflare Token и боевой домен подключаются только на Этапе 6 по окну, согласованному с оператором.
