# Развёртывание Sentinel на RU3 / RU4 / RU5

Пошаговая инструкция установки координационного кластера. Выполняется **после** того, как готовы: серверы RU3/RU4/RU5 (Linux + Docker), приватная сеть между ними (например, NetBird), публичные IP RU1/RU2 и домен сайта.

RU1/RU2 сами агентов не требуют — на них нужны только health-эндпоинты сайта (см. §8).

## 0. Предварения

На каждом из RU3/RU4/RU5:

```bash
# Docker + compose plugin (Debian/Ubuntu)
curl -fsSL https://get.docker.com | sh
sudo usermod -aG docker $USER   # перелогиниться
docker compose version
```

Склонировать репозиторий (на одной управляющей машине или на каждом сервере — зависит от выбранной схемы в §3):

```bash
git clone https://github.com/kabebon/Sentinel.git
cd Sentinel
```

## 1. Firewall

| Порт | Назначение | Кому открыт |
|---|---|---|
| 2379/tcp | etcd client API | только IP трёх узлов кластера + локально |
| 2380/tcp | etcd peer | только IP трёх узлов кластера |
| 7500/tcp | control API агента | только 127.0.0.1 (дефолт bind) |
| 9102/tcp | Prometheus | только 127.0.0.1 |

Пример для RU3 (ufw):

```bash
sudo ufw allow from 10.10.0.4 to any port 2379,2380 proto tcp
sudo ufw allow from 10.10.0.5 to any port 2379,2380 proto tcp
sudo ufw allow from 10.10.0.3 to any port 2379,2380 proto tcp
sudo ufw enable
```

## 2. Сертификаты etcd (mTLS)

На управляющей машине:

```bash
cd Sentinel/deploy
NODES="ru3=10.10.0.3 ru4=10.10.0.4 ru5=10.10.0.5" ./gen-etcd-certs.sh
```

(адреса — приватные/NetBird IP узлов). Получите `pki/<узел>/{server.pem,server-key.pem,ca.pem}` и общий `pki/{client.pem,client-key.pem}`.

Разложить по серверам (пример для RU3):

```bash
scp -r pki/ru3 deploy@ru3:~/Sentinel/deploy/pki/node
scp pki/client.pem pki/client-key.pem pki/ca.pem deploy@ru3:~/Sentinel/deploy/pki/agent/
```

`pki/agent` — соберите на каждом сервере: `mkdir -p pki/agent && cp pki/client*.pem pki/ca.pem pki/agent/`.
**`pki/ca-key.pem` остаётся только на управляющей машине.**

## 3. Сборка образа агента

Вариант А (по умолчанию в compose) — сборка на сервере, нужен только Docker:

```bash
cd ~/Sentinel
docker build -f Dockerfile.sentinel -t sentinel:local .
```

Вариант Б — собрать один раз и привезти на серверы без интернета:

```bash
docker build -f Dockerfile.sentinel -t sentinel:local .
docker save sentinel:local | ssh deploy@ru4 'docker load'
```

В compose секция `build` делает то же самое при `docker compose up --build`; если образ уже загружен, build просто переиспользует/пересоберёт при изменениях.

## 4. Конфиг агента

На RU3 и RU4 (watchdog, с Cloudflare-токеном) — `deploy/config.yaml` на базе `config.sample.sentinel.yaml`:

```yaml
cluster:
  id: kabeba-failover
  member_id: ru3              # на RU4 — ru4
  role: watchdog
  etcd_endpoints:
    - "https://10.10.0.3:2379"
    - "https://10.10.0.4:2379"
    - "https://10.10.0.5:2379"
  etcd_tls:
    ca_file: /etc/sentinel/etcd/ca.pem
    cert_file: /etc/sentinel/etcd/client.pem
    key_file: /etc/sentinel/etcd/client-key.pem
  session_ttl_seconds: 15

targets:
  primary:
    id: ru1
    hostname: site.example.com     # реальный домен сайта
    ip: 203.0.113.10               # публичный IPv4 RU1
    ipv6: "2001:db8::10"           # только если AAAA реально есть; иначе пусто
    health_path: /health/ready
  standby:
    id: ru2
    hostname: site.example.com
    ip: 203.0.113.11
    ipv6: "2001:db8::11"

health: { interval_seconds: 5, timeout_seconds: 3, failure_threshold: 3, recovery_threshold: 5, freshness_seconds: 15 }

failover:
  enabled: true
  auto_failback: false             # включить только после недели стабильной работы
  recovery_stability_seconds: 300

cloudflare:
  api_token: ${SENTINEL_CF_API_TOKEN}
  zone_id: ${SENTINEL_CF_ZONE_ID}
  record_name: site.example.com
  manage_a: true
  manage_aaaa: true                # false, если IPv6 нет
  ttl: 60
  on_drift: alert
```

На RU5 — то же самое, но:

```yaml
cluster:
  member_id: ru5
  role: witness          # без HTTP-проверок; токен Cloudflare не нужен и не выдаётся
```

(witness-конфиг можно не указывать cloudflare-секцию с реальным токеном — оставьте заглушку, агент-ru5 всё равно не станет лидером.)

## 5. Секреты

На каждом сервере — `deploy/.env` (копия `.env.example`):

```bash
ETCD_NODE_NAME=ru3
ETCD_ADVERTISE_IP=10.10.0.3
ETCD_INITIAL_CLUSTER=ru3=https://10.10.0.3:2380,ru4=https://10.10.0.4:2380,ru5=https://10.10.0.5:2380
ETCD_INITIAL_STATE=new           # только при первом запуске кластера!
ETCD_INITIAL_TOKEN=sentinel-kabeba
ETCD_PKI_DIR=./pki/node
AGENT_TLS_DIR=./pki/agent

SENTINEL_CF_API_TOKEN=...        # только RU3/RU4
SENTINEL_CF_ZONE_ID=...
SENTINEL_API_TOKEN=<случайная строка >=16 символов>   # openssl rand -hex 24
```

`.env` в git не коммитится.

## 6. Cloudflare API Token

В дашборде Cloudflare → My Profile → API Tokens → Create Token, шаблон «Edit zone DNS»:

- Permissions: **Zone → Zone → Read**, **Zone → DNS → Read**, **Zone → DNS → Edit**
- Zone Resources: **Include → Specific zone → ваш домен** (одна зона, не Global API Key!)

`Zone ID` — на странице обзорной карточки домена (справа внизу).

## 7. Запуск кластера

```bash
cd ~/Sentinel/deploy
docker compose up -d
docker compose logs -f agent     # смотреть до строки "Sentinel agent starting in watchdog mode"
```

Проверка etcd (на любом узле):

```bash
docker exec sentinel-etcd etcdctl \
  --endpoints=https://127.0.0.1:2379 \
  --cacert=/etc/etcd/pki/ca.pem --cert=/etc/etcd/pki/server.pem --key=/etc/etcd/pki/server-key.pem \
  endpoint health
# повторить endpoint status по всем трём endpoints — должно быть isLeader=true ровно на одном
```

Проверка агента и статус API (локально на сервере):

```bash
curl -s http://127.0.0.1:7500/api/health           # {"ok":true,"quorum":true}
curl -s -H "Authorization: Bearer $SENTINEL_API_TOKEN" http://127.0.0.1:7500/api/status | jq
curl -s -H "Authorization: Bearer $SENTINEL_API_TOKEN" http://127.0.0.1:7500/api/cluster | jq
```

Ожидаемо: `state: PRIMARY_ACTIVE`, `leader: ru3` или `ru4`, в `targets.primary.views` — свежие записи от ru3 и ru4.

## 8. Health-эндпоинты на сайте (RU1/RU2)

Sentinel проверяет `https://<домен>/health/ready` **по публичному IP** с правильными SNI/Host. Если у сайта ещё нет эндпоинтов — сделайте (пример для nginx + любой бэкенд):

- `location = /health/live` → 200 «ok» (процесс жив);
- `location = /health/ready` → 200, если backend+БД+Redis отвечают, иначе **503**;
- без секретов и внутренних адресов в ответе; размер ответа — байты;
- очень желательно включить их в `location` без редиректов и без кэша (`proxy_cache off; add_header Cache-Control "no-store"`).

## 9. Тестовый прогон без боевого DNS (обязательно до production!)

Укажите в конфиге RU3 `cloudflare.api_base_url: http://mock:8777` и добавьте в compose мок:

```yaml
  mock:
    build:
      context: ..
      dockerfile: Dockerfile.sentinel
    entrypoint: ["/bin/mockcloudflare"]
    command: ["--listen", "0.0.0.0:8777", "--zone", "testzone"]
    networks: [sentinel]
```

(`zone_id: testzone`, `api_token: любой`). Теперьfailover-цикл можно гонять сколько угодно: остановите веб-сервер RU1 (или измените `targets.primary.ip` на несуществующий) и наблюдайте:

```bash
curl -H "Authorization: Bearer $SENTINEL_API_TOKEN" http://127.0.0.1:7500/api/status | jq .state
curl http://127.0.0.1:8777/admin/records       # записи «Cloudflare» после переключения
```

Хаос-инъекции: `curl -X POST 'http://127.0.0.1:8777/admin/fail?mode=timeout&count=1'`, `?mode=500&count=3`, `admin/partial?on=true`.

## 10. Production-переключение

1. `docker compose down` у стенда с моком, убрать `api_base_url` из конфига, подставить боевой токен/zone_id, `docker compose up -d`.
2. Убедиться через `/api/status`, что `dns` показывает фактическую текущую запись (агент «усыновит» активный таргет).
3. Тестовый боевой failover по согласованному окну: остановить сервис на RU1 → наблюдать `PRIMARY_DEGRADED` (≈15 c) → `FAILOVER_PENDING` → `STANDBY_ACTIVE`, проверить сайт и Telegram → вернуть RU1 → `POST /api/failback` вручную (авто-failback пока выключен).
4. Неделя наблюдения → при желании `POST /api/auto-failback/enable`.

## 11. Веб-интерфейс

Дашборд встроен в бинарник и раздаётся тем же control API:

```bash
# на сервере
curl -s http://127.0.0.1:7500/ | head -1   # <!DOCTYPE html>

# с рабочей машины — через SSH-туннель (API наружу не публикуем!)
ssh -L 7500:127.0.0.1:7500 deploy@ru3
# затем открыть http://127.0.0.1:7500/ и ввести SENTINEL_API_TOKEN
```

Показывает: состояние FSM, кворум, лидера, health-обоих таргетов с разбивкой по чекерам, текущие DNS-записи, членов etcd, журнал событий; кнопки управления (maintenance, failover/failback, reconcile, override, auto-failback) — те же intents, что и у REST API, с подтверждениями.

## 12. Эксплуатация

| Операция | Команда |
|---|---|
| Включить maintenance (не переключать DNS при обновлении RU1) | `curl -X POST -H "Authorization: Bearer $T" -d '{"reason":"upgrade","ttl_seconds":1800}' http://127.0.0.1:7500/api/maintenance/enable` |
| Выключить maintenance | `POST /api/maintenance/disable` |
| Ручной failover / failback | `POST /api/failover` / `POST /api/failback` (`{"force":true}` — осознанно на неготовый таргет, попадает в аудит) |
| Починить DNS после внешней правки | `POST /api/reconcile` |
| Журнал событий | `GET /api/events?limit=100` |
| Метрики | `curl http://127.0.0.1:9102/metrics` |

**Замена упавшего etcd-члена** (например, RU5): на новом узле в `.env` → `ETCD_INITIAL_STATE=existing` и тот же `ETCD_INITIAL_CLUSTER`; на живом члене: `etcdctl member remove <id>` → `etcdctl member add ru5 --peer-urls=https://10.10.0.5:2380` → поднять контейнер. Снапшот-бэкап состояния: `etcdctl snapshot save snap.db` по cron на одном узле.

**Обновление агента**: `git pull && docker compose build agent && docker compose up -d agent` — по очереди, начиная с не-лидера; DNS-операции продолжит текущий лидер.

## 13. Что проверить после включения (чек-лист приёмки)

- [ ] `endpoint status` по трём etcd: кластер здоров, ровно один raft-leader
- [ ] `/api/cluster`: `quorum_ok: true`, Sentinel-лидер — ru3 или ru4
- [ ] `/api/status`: свежие views от **обоих** watchdog по обоим таргетам
- [ ] Telegram: пришло событие `leader_changed` при старте
- [ ] Тестовый прогон на моке: полный фейл-овер и фейлбек без ошибок
- [ ] `ports`: 2379/2380 недоступны с посторонних хостов (`nmap` с внешней машины)
- [ ] `controlapi` отвечает только на 127.0.0.1 (или за reverse proxy с auth)
- [ ] Авто-failback остаётся выключенным до отдельного решения
