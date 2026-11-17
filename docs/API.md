# Devour Client API — спецификация для оператора

Редакция: **2026-10-22**. Описывает протокол клиента Devour. Это описание
реализованного протокола, а не заявление о проверке внешнего сервиса.

Документ предназначен оператору VPN, который хочет выдавать доступ через своё
API и использовать приложение Devour. Собственные Telegram-бот, база данных и
внутренний способ создания VPN-пиров могут отличаться от эталонного сервера.
Совместимыми должны быть HTTP-ответы, подписи, шифрование и поведение операций.

Все адреса в примерах условные: `api.operator.example`, `entry.operator.example`
и `192.0.2.10` не являются адресами сервиса. Значения вида `<...>` — заполнители.
Они не являются ключами, токенами, подписями или готовыми запросами.

## Содержание

1. [Минимальная реализация и границы совместимости](#minimum)
2. [Транспорт, заголовки и форматы](#transport)
3. [Полный перечень маршрутов](#routes)
4. [Bootstrap и ключ доступа](#bootstrap)
5. [DPoP и идемпотентность](#auth)
6. [Регистрация устройства и сессия](#enrollment)
7. [Каталог и публичная конфигурация](#catalog)
8. [Подписи и профиль](#manifest)
9. [Шифрование конфигураций и CBOR](#envelope)
10. [Получение, продление и восстановление профиля](#renewal)
11. [Выбор выхода и подписка](#subscription)
12. [Устройства, pairing и диагностика](#devices)
13. [Настройки, уведомления и обновления](#metadata)
14. [Дополнительные transport/ruleset-ресурсы](#extensions)
15. [Ошибки, версии и проверка совместимости](#errors)
16. [Карта исходников и стандартов](#sources)

<a id="minimum"></a>
## 1. Минимальная реализация и границы совместимости

Для обычной активации и дальнейшего подключения нужны:

- bootstrap: выдача ключа доступа v2 с адресами API;
- `POST /v1/enrollment/challenge`, `POST /v1/enrollment/complete`;
- `POST /v1/session/refresh`, `GET /v1/profile`;
- корректная подпись профиля и HPKE-конверты для установленного агента;
- `POST /v1/profile/reconcile` для восстановления и
  `DELETE /v1/devices/{device_id}` для отзыва текущего устройства;
- обработка ошибок, повторов, истечения подписки и отзыва доступа.

Рекомендуется `GET /healthz` с `200 application/json` и `{"ok":true}` для
origin probe. Это необязательный handler: текущий probe принимает также любой
TLS-аутентифицированный `4xx` как признак доступного origin; тело `200` не
разбирается (`client:src/client/QtNetworkClientApi.cpp:1084`).

Рекомендуется публиковать подписанный `GET /v1/catalog`: он сообщает возможности
оператора. В текущем клиенте отсутствие необязательного каталога само по себе не
должно блокировать проверку доступности API. Подписка, список устройств,
pairing, notices, policy, выбор выхода и расширенные transport/ruleset-функции
описаны отдельно. Если возможности нет, возвращайте предусмотренный `404`,
а не успешный ответ с выдуманными полями.

**Доверие к оператору требуется настроить заранее.** Ключ доступа задаёт origin,
но не разрешает новый ключ подписи. Настроенный клиент использует текущий и
необязательный следующий Ed25519-ключ из сборки, а также настройки TLS-доверия.
Для своего оператора сегодня нужен клиент с разрешёнными публичными ключами и
TLS-настройками. Автоматической регистрации произвольного оператора через
ответ `/v1/public-configuration` нет. Ввод ключа чужого оператора в уже выпущенный
бинарник сам по себе не гарантирует совместимость.

Для сборки задаются публичные параметры
`DEVOUR_MANIFEST_SIGNING_KEY_ID`, `DEVOUR_MANIFEST_SIGNING_PUBLIC_KEY_HEX`,
необязательные `DEVOUR_MANIFEST_NEXT_SIGNING_KEY_ID` и
`DEVOUR_MANIFEST_NEXT_SIGNING_PUBLIC_KEY_HEX`. Приватный ключ подписи остаётся
у оператора. Адреса VPN-узлов поставляются в профилях, не зашиваются в приложение.

Продуктовые правила:

- выбор протокола относится к **входу**; один выбранный выход устройства действует
  для всех его протоколов;
- адаптивный режим направляет российские назначения напрямую с входного узла;
- проверка тарифа, Premium, квот и допустимых маршрутов выполняется сервером;
- русская локализация основная; отсутствие перевода не меняет авторизацию;
- профиль требует минимум два поддерживаемых кандидата из разных fault domains.
  Один узел, продублированный под двумя названиями, не даёт реальной отказоустойчивости.

<a id="transport"></a>
## 2. Транспорт, заголовки и форматы

### 2.1 Origin и HTTPS

Origin — `https://host[:port]`, без пользовательских данных, query и fragment.
Пути ниже присоединяются к origin. HTTP без TLS допустим только в специальных
локальных тестах; перенаправления API клиент не выполняет. Сервер за TLS-proxy
должен проверять DPoP относительно внешнего доверенного origin, а не внутреннего
HTTP-адреса. Заголовку от произвольного proxy доверять нельзя.

Поддерживаются HTTPS/TCP и, при соответствующей сборке, HTTP/3 через UDP-помощник.
API остаётся тем же HTTP-протоколом: специальный JSON-over-UDP сервер не нужен.
TLS, CA/SPKI/leaf-проверки выбираются настройками сборки; смена origin и подписи
DPoP согласована. При fallback клиент не принимает новый pin от недоверенного
peer. Для TCP применяется TLS 1.2 или новее.

Клиент не использует cookies, автоматическую HTTP-аутентификацию или обычный
HTTP-кэш. Запрашивает `Accept-Encoding: identity`. На обычные API-ответы
эталонный сервер выставляет `Cache-Control: no-store`. Локально проверенный
криптографический кэш приложения — отдельный механизм.

### 2.2 Заголовки

| Заголовок | Правило |
|---|---|
| `X-Request-ID` | На запросах API канонический UUID в нижнем регистре. Ответ возвращает тот же UUID. Повторяющиеся/несогласованные значения недопустимы. |
| `Content-Type` | Для JSON-тела запроса ровно `application/json`; эталонный сервер отвергает параметр `charset`. GET без тела не требует его. |
| `Accept` | Обычно `application/json`; профиль — `application/vnd.devour.profile+json`. |
| `Authorization` | На запросах сессии `DPoP <access_token>`, не `Bearer`. Enrollment/refresh/pairing имеют свои правила ниже. |
| `DPoP` | Compact JWS с доказательством владения ключом; максимум 4096 символов. |
| `Idempotency-Key` | Для мутаций 16–128 символов `[A-Za-z0-9._:-]`; сохраняется для повторов той же операции. GET его не требует. |
| `If-None-Match` | Только для ресурсов с условным чтением. Передаётся ранее принятый ETag. |
| `Date` | Рекомендуется корректное серверное HTTP-время. Клиент использует его для ограниченной временной аренды сессии; это не замена подписи профиля. |
| `Retry-After` | При временном отказе — секунды; клиент также умеет HTTP-date. Планирование ограничено максимумом 86400 секунд. |
| `X-Devour-Client-Version` | Текущая версия бинарника `major.minor.patch` на catalog/profile/exits. Не доказательство полномочий. |
| `X-Devour-Profile-Boot-ID` | 64 lowercase hex от локального агента; передаётся парой со следующим заголовком при выдаче schema2. |
| `X-Devour-Profile-Boot-Elapsed-Ms` | Десятичный uint64 из той же выборки агента. |
| `X-Devour-Profile-Refresh` | Значение `required`, только парой с `X-Devour-Profile-Min-Version`. |
| `X-Devour-Profile-Min-Version` | Положительный uint64, требование обновить профиль; не право выбрать произвольную версию. |
| `X-RB-Subscription-Schema` | `2` выбирает подписанную подписку; отсутствие/`1` — legacy schema1. |

Сервер также понимает `X-RB-Profile-Capabilities: partial-renewal-v1`.
Текущий `QtNetworkClientApi` этот capability не объявляет. Не считайте его
обязательным и не отправляйте расширенный ответ старому клиенту автоматически.
Transport и ruleset имеют отдельные capability-заголовки; формат exits
выбирается по X-Devour-Client-Version, как описано ниже.
Строка `User-Agent` исторически содержит `Devour/0.1 ClientApi/1`;
для определения возможностей используйте явную версию, а не этот литерал.

### 2.3 JSON и ограничения

- UTF-8 JSON, объект верхнего уровня. Дубликаты ключей, NaN/Infinity, лишние поля
  строгих моделей и неверные типы отвергаются. Не заменяйте integer строкой.
  Серверный request parser ограничивает глубину JSON значением 16.
- Времена подписанных документов: `YYYY-MM-DDTHH:MM:SSZ`, секунды UTC без дроби.
- UUID отправляйте канонически, с дефисами, в нижнем регистре.
- API запрещает query string, кроме точного
  `/v1/notices?locale=ru|en|zh|fr|de`. Дополнительные параметры не допускаются.
- Базовые клиентские пределы: запрос 64 KiB, ответ 1 MiB, ошибка 16 KiB,
  заголовки ответа 32 KiB, глубина JSON 32. У отдельных ресурсов предел ниже.
  Парсер профиля имеет отдельный предел 5 MiB/глубину 8; это не разрешение
  превышать предел HTTP-транспорта.
- Обычный deadline клиента 15 секунд, completion enrollment/pairing и выбор
  выхода — до 30 секунд в рамках общего deadline операции. Долгую работу
  необходимо продолжать безопасно при повторе, не создавать дубликаты пиров.

<a id="routes"></a>
## 3. Полный перечень маршрутов

Обозначения: **session** = Authorization + proof ключом устройства с `ath`;
**device** = proof ключом устройства без access token;
**key/code** = один из способов авторизации enrollment.
`I` означает обязательный `Idempotency-Key`. Публичные `/v1` запросы тоже
передают `X-Request-ID`. `200/304` обозначает поддерживаемое условное чтение.

| Метод и путь | Авторизация | I | Успех / назначение |
|---|---|---|---|
| `GET /healthz` | публичный | — | `200`, проверка доступности origin |
| `GET /v1/catalog` | публичный | — | `200`, подписанный каталог |
| `GET /v1/public-configuration` | публичный | — | `200`, недоверенные сведения для сравнения оператором |
| `POST /v1/enrollment/challenge` | key/code | да | `200`, challenge + nonce |
| `POST /v1/enrollment/complete` | device + challenge nonce | да | `200`, сессия + подписанный профиль |
| `POST /v1/session/refresh` | device + refresh в теле | да | `200`, ротированная сессия |
| `GET /v1/profile` | session | — | `200/304`, профиль |
| `POST /v1/profile/reconcile` | session | да | `202`, операция принята |
| `DELETE /v1/devices/{device_id}` | session текущего устройства | да | `200`, собственное устройство отозвано |
| `GET /v1/subscription` | session | — | `200`, schema1; `200/304`, schema2 |
| `GET /v1/exits` | session | — | `200`, текущий выход и варианты |
| `POST /v1/exits` | session | клиент отправляет* | `200`, итоговый выбор выхода |
| `GET /v1/locations` | session | — | `200/304`, подписанные локации |
| `GET /v1/devices` | session | — | `200/304`, подписанный список устройств |
| `PATCH /v1/devices/{device_id}` | session аккаунта | да | `200`, обновлённый подписанный список |
| `POST /v1/devices/{device_id}/revoke` | session аккаунта | да | `202`, подписанная операция отзыва другого устройства |
| `GET /v1/status` | session | — | `200/304`, агрегированное состояние сервисов |
| `POST /v1/diagnostics` | session + согласие | да | `201`, подписанная квитанция |
| `POST /v1/pairing/claim` | device + binding nonce | да | `200`, подписанное состояние pairing |
| `GET /v1/pairing/{pairing_id}` | device + pairing nonce | — | `200/304`, подписанное состояние |
| `POST /v1/pairing/{pairing_id}/complete` | device + pairing nonce | да | `200`, сессия/профиль и подписанная квитанция |
| `GET /v1/client-config` | session | — | `200/304`, политика оператора |
| `GET /v1/notices` | session | — | `200/304`, уведомления выбранной локали |
| `GET /v1/transport-policy` | session + capability | — | `200/304`, transport policy |
| `GET /v1/transport-control` | session + capability | — | `200/304`, transport control |
| `GET /v1/rulesets/{name}` | session + capability | — | `200/304`, подписанные метаданные ruleset |
| `GET /ruleset-assets/{digest}` | session | — | `200/304`, проверяемый бинарный ресурс |

`GET /readyz` и `GET /internal/metrics` существуют для эксплуатации эталонного
сервера, не являются протоколом приложения. Не публикуйте monitoring как
альтернативный способ авторизации клиента.

`client_api/contracts/client-api.openapi.json` отражает более ранний базовый
контракт и не содержит всех строк этой таблицы.

*Для `POST /v1/exits` клиент формирует Idempotency-Key, но текущий сервер
не требует и не использует его: повторная установка того же выхода должна
быть безопасна по самой семантике операции. Это исключение из общего журнала
идемпотентных мутаций.

<a id="bootstrap"></a>
## 4. Bootstrap и ключ доступа

### 4.1 Печатный ключ v2

Ключ содержит 128 случайных бит и один либо два IPv4 origin. Поля в порядке
старших битов вперёд:

```text
marker 10 (2 bits)
secret (128 bits)
endpoint[0] = IPv4 (32 bits) || port (16 bits)
[endpoint[1] = IPv4 (32 bits) || port (16 bits)]
CRC (20 bits)
zero padding to a multiple of 5 bits
```

Алфавит Crockford: `0123456789ABCDEFGHJKMNPQRSTVWXYZ`.
Один endpoint даёт ровно 40 символов, два — 50. Для печати — группы по четыре
через `-` (49/62 символа вместе с разделителями). Парсер нечувствителен к
регистру, понимает `O→0`, `I→1`, `L→1`; `U` недопустим. Разделители `-`, пробел,
tab, CR и LF удаляются до декодирования.

CRC-20K/3.3: width=20, polynomial=`0x9BDF3`, init=0, xorout=0, без отражения;
считается по всем предшествующим битам marker/secret/endpoints. Для каждого бита:
`feedback = top_bit(remainder) XOR input_bit`; сдвинуть remainder влево,
ограничить 20 битами; при feedback=1 выполнить XOR с polynomial.
Конечный padding должен быть нулевым.

Endpoint декодируется в `https://IPv4:port`, включая явный `:443`.
Нельзя кодировать порт 0, `0.0.0.0`, `255.255.255.255` или два одинаковых origin.
DNS-имя и IPv6 в этом формате bootstrap не помещаются. Последующая подписанная
политика API может задавать HTTPS origins с DNS-именами.

Старый формат из 28 символов сервер ещё распознаёт для миграции. Текущий
клиент возвращает для него `LegacyFormat`; это не поддержка активации старым
форматом ключа.

### 4.2 Производные значения

```text
H(domain, secret) = SHA256(ASCII(domain) || 0x00 || secret)
access_key_id = lowercase_hex(first16(H("devour.access-key.id.v1", secret)))
access_signing_seed = H("devour.access-key.sign.v1", secret)
access_verifier_x = base64url_no_padding(Ed25519PublicKey(access_signing_seed))
```

Оператор хранит идентификатор и публичный verifier, привязанные к правам
аккаунта. Печатный ключ не передаётся в API. Изменение origins при сохранении
secret не меняет идентичность ключа. Ключи устройства и ключ доступа различны.

Nonce proof для challenge с `access_key_id`:

```text
base64url_no_padding(SHA256(
  ASCII("devour.access-key.bind.v1")
  || 0x00 || UTF8(device_signing_jwk.x)
  || 0x00 || UTF8(encryption_key_id)
  || 0x00 || UTF8(platform)
  || 0x00 || UTF8(app_version)))
```

<a id="auth"></a>
## 5. DPoP и идемпотентность

### 5.1 Подпись запроса

Механизм основан на [DPoP, RFC 9449](https://www.rfc-editor.org/rfc/rfc9449).
Это конкретный профиль DPoP приложения, не полный OAuth authorization server.
Compact JWS имеет три части unpadded base64url, соединённые точками.

Защищённый header имеет ровно такую форму; `x` — публичные 32 байта Ed25519:

```json
{"alg":"EdDSA","jwk":{"crv":"Ed25519","kty":"OKP","x":"<base64url public key>"},"typ":"dpop+jwt"}
```

Обязательные claims: `htm` (точный HTTP-метод), `htu` (внешний HTTPS origin
+ путь, без query), `iat` (Unix seconds integer), `jti` (свежий канонический
UUID). Допустимые дополнительные claims: `nonce`, `ath`. Лишние header/claim
поля, алгоритмы и типы ключей не поддерживаются.

- Каждый новый HTTP-запрос получает новый proof и `jti`. Сервер хранит replay
  guard, включая запросы с разных разрешённых origins.
- Допуск часов эталонного сервера — ±300 секунд. При корректно привязанном
  `clock_skew` клиент может исправить оценку времени и создать новый proof.
- Для session-запроса `ath = base64url_no_padding(SHA256(ASCII(access_token)))`.
- Refresh подписывается ключом устройства **без `ath` и без `nonce`**;
  credential передаётся в теле и связывается с устройством сервером.
- Complete enrollment использует ключ устройства и nonce challenge, без `ath`.
- Challenge по ключу доступа подписан **ключом доступа** и содержит binding nonce
  из раздела 4; отправленный device JWK относится к будущей сессии.
- Для одноразового enrollment code DPoP на challenge не нужен; complete остаётся
  доказательством владения ключом устройства.
- Pairing имеет собственные nonce, см. раздел 12.

Thumbprint устройства: SHA256 компактного JSON с отсортированными ключами
`{"crv":"Ed25519","kty":"OKP","x":"..."}`, результат unpadded base64url.
Заголовок Authorization связывается с тем же устройством и public key.
Смена origin требует нового proof с новым `htu`; прежний proof повторять нельзя.

### 5.2 Повтор мутации

При timeout неизвестно, успел ли сервер создать устройство/пир/операцию.
Повтор должен иметь прежний `Idempotency-Key` и семантически то же тело,
но новый proof, `jti` и request ID. Храните результат и привязку операции
durably; одна операция не должна выделять повторные ресурсы.

Один ключ идемпотентности с другим телом даёт `409 idempotency_conflict`.
Ещё выполняющаяся операция может вернуть `409 request_in_progress` с задержкой.
Временные provisioning/recovery-ошибки не разрешают начинать новую операцию.
Смена origin тоже не должна создавать новую логическую мутацию.

Идемпотентность не равна вечному воспроизведению прежних секретов. При повторе
ответов enrollment/session сервер перепроверяет актуальность устройства,
прав и refresh family перед replay.
Если успешный результат уже вытеснен другой операцией, возвращается
`409 stale_operation`. Восстановление текущего результата может обновить access
token; used/revoked refresh credential возвращать как действующий нельзя.

<a id="enrollment"></a>
## 6. Регистрация устройства и сессия

### 6.1 `POST /v1/enrollment/challenge`

Тело — ровно один из `access_key_id` или `enrollment_code` плюс все общие поля:

| Поле | Значение/ограничение |
|---|---|
| `access_key_id` | 32 lowercase hex; вместе с proof ключа доступа |
| `enrollment_code` | Альтернатива: 8–64 символа `[A-Z0-9-]`, одноразовое разрешение |
| `device_signing_jwk` | `{kty:"OKP", crv:"Ed25519", x:<43 base64url chars>}` |
| `device_encryption_public_key` | 32 байта X25519, 43 символа unpadded base64url |
| `encryption_key_id` | `x25519-` + первые 56 lowercase hex SHA256(raw encryption public key) |
| `platform` | `windows`, `macos`, `linux`; mobile в этой модели пока не принимается |
| `app_version` | `major.minor.patch` |

Не передавайте отсутствующий альтернативный credential как строку/null:
используйте только выбранное поле. Не отправляйте приватные ключи устройства.
На Windows encryption identity принадлежит агенту; GUI получает публичную часть.

Схематический запрос:

```json
{
  "access_key_id":"<32 lowercase hex>",
  "device_signing_jwk":{"kty":"OKP","crv":"Ed25519","x":"<43 base64url chars>"},
  "device_encryption_public_key":"<43 base64url chars>",
  "encryption_key_id":"x25519-<56 lowercase hex>",
  "platform":"windows",
  "app_version":"0.4.2"
}
```

Успех `200 application/json`, поля:
`challenge_id` (UUID), `nonce` (22–128 `[A-Za-z0-9_-]`),
`expires_at`, `server_time` (оба UTC timestamps).
Сервер связывает challenge с точными ключами, платформой, версией и правами
выданного разрешения. Одного корректного синтаксиса ключа недостаточно.

### 6.2 `POST /v1/enrollment/complete`

Тело `{"challenge_id":"<UUID>"}`. Proof подписан ключом устройства, содержит
выданный nonce. Для schema2 приложите оба profile-boot заголовка.
Сервер проверяет действующие права и создаёт конфигурации кандидатов.

Успех `200 application/json`, обязательные поля:

| Поле | Смысл |
|---|---|
| `token_type` | Ровно `DPoP` |
| `access_token` | Непрозрачная ASCII-строка 32–4096 символов |
| `access_expires_at` | UTC timestamp |
| `refresh_credential` | Непрозрачная ASCII-строка 32–2048 символов |
| `refresh_family_id` | UUID семейства ротации |
| `device_id` | UUID зарегистрированного устройства |
| `profile_id` | UUID профиля устройства |
| `encryption_key_id` | Тот же recipient, который зарегистрирован на challenge |
| `signed_manifest` | JSON-объект подписанного профиля, не JSON-строка |

Клиент проверяет подпись и привязку manifest к device/recipient до активации.
HTTP 200 с непроверяемым профилем не означает успешного подключения.

### 6.3 `POST /v1/session/refresh`

Тело `{"device_id":"<UUID>","refresh_credential":"<opaque value>"}`.
Authorization access token не нужен. Proof — ключ устройства, без `ath`/`nonce`.
Возвращаются только пять полей сессии из таблицы выше, без manifest/device ID.
Успешный refresh ротирует refresh credential и выдаёт новый access token.

Повтор успешной операции делается с её прежним Idempotency-Key. Повторное
использование использованного refresh в другой операции — нарушение ротации,
которое может отзывать семейство. Истечение access token не должно заставлять
пользователя повторно вводить ключ, пока refresh и права действительны.
Точные TTL задаёт оператор; клиент не должен выводить их из длины токена.

<a id="catalog"></a>
## 7. Каталог и публичная конфигурация

`GET /v1/catalog` возвращает подписанный объект с точными полями:

```text
schema: 1
issued_at, expires_at: UTC timestamps
minimum_client_version: major.minor.patch
protocols: 1..64 unique protocol codes
signature: signature object using devour-json-v1
```

Совместимые коды — `[a-z0-9][a-z0-9_-]{1,63}`, producer сортирует их.
Публичные имена: wireguard/amneziawg/xray/hysteria2/openvpn; это не всегда
значения candidate.protocol (таблица в разделе 9.3).
Producer допускает срок 1–86400 секунд, но **этот клиент требует не более
3600 секунд**, issued_at≤now+300s и now<expires_at. Default producer — 300 секунд.
Для antirollback каталог использует Unix seconds issued_at как version:
изменённое unsigned содержимое должно иметь более поздний issued_at, даже
если две публикации произошли в одну секунду. Более раннее время — откат,
тот же issued_at с другим unsigned hash — конфликт.
Наличие кода в
каталоге не устанавливает adapter и не выдаёт права на VPN: подключение
разрешает подписанный профиль конкретного устройства. Не публикуйте кандидатов
нового протокола старому клиенту без проверки возможностей.

Схема: [client-catalog.schema.json](../contracts/client-catalog.schema.json).

`GET /v1/public-configuration` имеет форму:

```text
schema: 1
kind: "devour-public-configuration"
origins: 1..4 unique HTTPS origins
manifest: {schema, local_agent_protocol_version, minimum_client_version, epoch}
signing: {alg:"ed25519", key_id, public_key_hex}
```

`public_key_hex` — 64 lowercase hex, публичный Ed25519-ключ. Для schema1 epoch=0;
для schema2 protocol=6 и epoch≥1. У этого ответа **нет application-level
подписи**, а сообщённый public key носит информационный характер. Проверка
HTTPS **не разрешает** замену trust anchors. Ответ предназначен для сверки
и настройки по независимому доверенному
каналу. Схема:
[public-configuration.schema.json](../contracts/public-configuration.schema.json).

<a id="manifest"></a>
## 8. Подписи и профиль

### 8.1 Подписываемые байты

Для профиля schema1 и обычных подписанных ресурсов signature:

```json
{
  "alg":"ed25519",
  "canonicalization":"devour-json-v1",
  "key_id":"operator-current",
  "value":"<standard padded Base64 of 64 signature bytes>"
}
```

Для профиля schema2 строка canonicalization — `devour-json-v2`. Алгоритм:

1. Удалить **всё** верхнеуровневое поле `signature`.
2. Рекурсивно сортировать ключи объектов лексикографически; порядок массивов
   сохранить. Сериализовать без пробелов и переносов, с разделителями `,` и `:`.
3. Получить UTF-8 байты, без NaN/Infinity, BOM и завершающего LF.
4. Подписать чистым Ed25519, без prehash и дополнительного доменного префикса.
5. Записать 64 байта подписи в **standard Base64 с padding**, ровно 88 символов
   с окончанием `==`. `key_id` — разрешённый идентификатор 1–64 символа
   `[a-z0-9][a-z0-9._-]*`.

Эквивалентная сериализация Python для допустимого документа:

```python
json.dumps(unsigned, ensure_ascii=False, allow_nan=False,
           sort_keys=True, separators=(",", ":")).encode("utf-8")
```

Это собственная канонизация Devour, не заявление о применении JCS.
Эталонный Python signer дополнительно требует ASCII результата. Поэтому
безопасный совместимый набор текстовых полей manifest — ASCII, хотя C++
парсер разрешает UTF-8 в `display_name`/`city`. В новых ресурсах подписи
человеческий текст передаётся как `*_b64` (UTF-8 внутри standard Base64).
Произвольное добавление полей к подписанным объектам не является совместимым
расширением: строгие парсеры могут отвергнуть документ.

### 8.2 Общие поля профиля

| Поле | Ограничение |
|---|---|
| `schema` | 1 или 2; настроенный текущий клиент принимает оба |
| `profile_id`, `device_id` | UUID профиля и получателя; должны совпасть с enrollment |
| `version` | Монотонная версия содержимого профиля, integer 1..2^63−1 |
| `issued_at` | UTC timestamp |
| `min_client_version` | Три числовых компонента, каждый помещается в uint32 |
| `strategy` | `auto`, `stable`, `manual` |
| `exit_policy` | Ровно `{region, server_managed_failover:true}`; region — `[a-z0-9][a-z0-9-]{1, 31}` |
| `failover` | Политика из таблицы ниже |
| `candidates` | 2–40 кандидатов с уникальными candidate_id |
| `signature` | Подпись всего объекта без этого поля |

`failover` имеет ровно шесть полей:

| Поле | Значение |
|---|---|
| `failure_threshold` | integer 1..10 |
| `connect_grace_sec` | integer 5..120 |
| `candidate_cooldown_sec` | integer 10..3600 |
| `minimum_dwell_sec` | integer 0..3600 |
| `max_switches_per_15m` | integer 1..30 |
| `preempt_to_primary` | boolean |

Каждый кандидат:

| Поле | Ограничение |
|---|---|
| `candidate_id` | UUID |
| `entry_code` | `[a-z0-9][a-z0-9_-]{1, 31}`; логический идентификатор входа |
| `fault_domain` | `[a-z0-9][a-z0-9._/-]{0, 63}`; домен отказа |
| `protocol` | `[a-z0-9][a-z0-9_-]{1, 63}`; код установленного adapter |
| `priority` | integer 0..1000; меньшее число предпочтительнее в начальной сортировке; last-good policy может изменить порядок |
| `transport` | `udp`, `udp-quic`, `tcp`, `tcp-tls` |
| `probe_policy` | `tunnel-native+https204` либо `tunnel-native+https204+connectivity-only` |
| `config_envelope` | HPKE-конверт из раздела 9 |
| `display_name`, `city` | Необязательные display-only строки 1–64 codepoints, без C0/DEL |

Подпись проверяется **до** исключения неподдерживаемых протоколов. Device ID и
recipient каждого конверта, включая неподдерживаемые кандидаты, должны быть
правильными. После фильтрации нужны кандидаты минимум из **двух** различных
fault domains. Один действующий кандидат не удовлетворяет этому контракту.

Сохранённые схемы:
[profile-manifest.schema.json](../contracts/profile-manifest.schema.json),
[profile-manifest-v2.schema.json](../contracts/profile-manifest-v2.schema.json).
**Известное отставание клиентского JSON Schema:** в первом файле enum
probe_policy содержит только `tunnel-native+https204`, тогда как текущие C++
парсеры и server schema принимают также `tunnel-native+https204+connectivity-only`.
Schema2 ссылается на этот же candidate definition. Для проверки обоих значений
используйте `contracts/profile-manifest.schema.json`
и фактический parser, а не только клиентский vendored schema. Reference renewal
для новых профилей использует connectivity-only; старый вариант может приводить
к перевыпуску.
Дополнительные семантические проверки:
`client:src/profile/ManifestParser.cpp:720`,
`client:src/profile/ManifestTrust.cpp:92`.

### 8.3 Время schema1

Schema1 добавляет обязательное `expires_at`. Допускается:

```text
0 < expires_at - issued_at <= 48 hours
issued_at <= now + 300 seconds
now < expires_at
```

Других полей времени/epoch/boot в schema1 нет.

### 8.4 Время schema2

Schema2 **не содержит `expires_at`** и вместо него добавляет:
`refresh_after`, `not_before`, `not_after`, `offline_usable_until`,
`continue_existing_until`, `epoch`, `boot_session_id`,
`boot_elapsed_milliseconds`. Поля времени имеют одинаковый UTC-формат.

```text
issued_at <= not_before <= refresh_after < offline_usable_until
offline_usable_until <= continue_existing_until <= not_after
offline_usable_until - issued_at <= 48 hours
continue_existing_until - offline_usable_until <= 24 hours
epoch in 1..2^63-1
```

Также issued_at≤now+300s. Reference issuer требует положительные Unix seconds
и not_after≤4102444800 (2100-01-01T00:00:00Z).
`refresh_after` — срок обновить профиль; его достижение само по себе не
запрещает текущий профиль. Новое подключение требует `now >= not_before` и
`now < offline_usable_until`. `continue_existing_until` ограничивает уже
установленный туннель, а `not_after` — абсолютный срок credential epoch.
Локальная политика может закончить сессию раньше.

`boot_session_id` — 64 lowercase hex, непрозрачное доказательство от агента;
`boot_elapsed_milliseconds` — uint64 из той же выборки. Оператор переносит их
из HTTP-заголовков в подписанный профиль и HPKE AAD. Он не придумывает proof и
не заменяет его raw boot ID. Агент связывает подписанное `issued_at` с ходом
монотонного времени; поздняя первая установка профиля не начинает TTL заново.
Эталонный issuer ограничивает сроки действием подписки.

### 8.5 Версии и ротация доверия

Для каждого profile ID клиент сохраняет старшую принятую version, epoch и SHA256
канонического **неподписанного** содержимого. Меньшая version отвергается.
Равная принимается только при том же epoch и hash; новое содержимое с тем же
номером — конфликт. Большая version с меньшим epoch — откат. Для schema1 epoch=0,
поэтому переход обратно после принятия положительного epoch запрещён.

Для ротации signer сначала распространите доверие к следующему публичному
ключу, затем подпишите им документы, позднее удалите старый ключ из новых
сборок. Новая подпись сама не разрешает неизвестный ключ. Не меняйте содержимое
с прежней version; переподпись того же содержимого уже доверенным ключом не
меняет его unsigned hash.

<a id="envelope"></a>
## 9. Шифрование конфигураций и CBOR

### 9.1 HPKE-конверт

```json
{
  "version":1,
  "recipient_key_id":"x25519-<56 lowercase hex>",
  "ciphertext":"<standard padded Base64 of enc || ct>"
}
```

Используется [HPKE, RFC 9180](https://www.rfc-editor.org/rfc/rfc9180), Base mode:
KEM `DHKEM(X25519,HKDF-SHA256)` (`0x0020`), KDF HKDF-SHA256 (`0x0001`),
AEAD AES-128-GCM (`0x0001`). `info` — ASCII `Devour credential envelope v1`,
без NUL. На каждый конверт создаётся новая ephemeral X25519-пара, выполняется
одна операция шифрования с sequence=0. Нулевой shared secret отвергается.

Binary wire: `enc` (32 байта ephemeral public key) + ciphertext + 16-byte GCM tag.
Полный конверт максимум 196608 байт; plaintext 1–196560 байт. JSON ciphertext
использует standard Base64 с padding. Не путайте его с unpadded base64url
публичных ключей, DPoP и JWK.

### 9.2 Точный AAD

Все integers big endian. `lp16(s)` — uint16 **длины ASCII-байтов**, затем байты
строки. Конкатенация без дополнительных разделителей:

```text
ASCII("Devour.CredentialEnvelope.AAD.v1")
u32(local_agent_protocol_version)
u32(envelope_version = 1)
lp16(profile_id)
lp16(device_id)
u64(manifest_version)
u32(failover.connect_grace_sec)

# Only protocol v6:
u8(schema2_validity_present ? 1 : 0)
# Only when the flag is 1:
u64(issued_at as Unix seconds)
u64(refresh_after as Unix seconds)
u64(not_before as Unix seconds)
u64(offline_usable_until as Unix seconds)
u64(continue_existing_until as Unix seconds)
u64(not_after as Unix seconds)
u64(epoch)
lp16(boot_session_id)
u64(boot_elapsed_milliseconds)

lp16(candidate_id)
lp16(entry_code)
lp16(fault_domain)
lp16(protocol)
u32(priority)
u8(transport)
u8(probe_policy)
lp16(exit_policy.region)
lp16(recipient_key_id)
```

Transport enums: udp=0, udp-quic=1, tcp=2, tcp-tls=3.
Probe enums: обычная проверка=0, connectivity-only=1.
В v5 отсутствует **весь** блок validity, включая флаг.

Текущий агент использует protocol **6**. Для него даже профиль schema1 должен
иметь v6 AAD с флагом 0. Schema2 использует v6 с флагом 1. Сохранённый server
default schema1/protocol5 предназначен старым callers и не является правильным
default для текущего агента. Сначала окончательно определите метаданные
кандидатов/профиля, затем зашифруйте каждый plaintext с этим AAD и подпишите
готовый manifest. Изменение AAD после шифрования нарушит проверку GCM.

### 9.3 Типизированные plaintext-конфигурации

Распознаваемое соответствие протоколов текущего агента:

| candidate.protocol | Код каталога | CBOR codec | manifest transport |
|---|---|---|---|
| `wg_adaptive` | `wireguard` | WireGuard | `udp` |
| `amneziawg` | `amneziawg` | AmneziaWG | `udp` |
| `xray_client` | `xray` | VLESS Reality | `tcp-tls` |
| `vmess` | `vmess` | Xray entry v2 / VMess AEAD | `tcp` либо `tcp-tls` |
| `trojan` | `trojan` | Xray entry v2 / Trojan | `tcp-tls` |
| `shadowsocks` | `shadowsocks` | Xray entry v3 / Shadowsocks AEAD и SS2022 | `tcp` либо `udp`, один вход с обоими транспортами |
| `vless_tls` | `vless_tls` | Xray entry v3 / VLESS с проверяемым TLS | `tcp-tls` |
| `hysteria2`, `hy2_adaptive`, `hy2_adaptive_lan`, `hy2_xray`, `hy2_xray_lan` | `hysteria2` | Hysteria2 | `udp-quic` |
| `openvpn` | `openvpn` | OpenVPN | `udp` либо `tcp-tls` |

Это registry кодеков, не обещание наличия всех engines в любой сборке.
Расширение roadmap 12 добавляет VMess/Trojan в desktop-клиент; серверная выдача
в этой работе не изменялась. Его точный формат и ограничения описаны в
[Xray entry v2](../contracts/xray-entry-v2.md). Выдавайте эти кандидаты только
клиенту и агенту с соответствующими capabilities; старым приложениям нужен
прежний набор протоколов. Мобильные handoff пока не объявляют это расширение.
Второй проход добавляет Shadowsocks с нативным UDP под той же сетевой защитой,
VLESS TLS и офлайн-разбор ссылок VLESS/Shadowsocks/Hysteria2 для следующего
пункта импорта сторонних ключей. Формат v3, ограничения SIP002, защита UDP и
явный generic-auth Hysteria2 описаны в [Xray entry v3](../contracts/xray-entry-v3.md).
Старые CBOR v1/v2 не переопределяются; серверная выдача и UI импорта этим
контрактом не включаются.
В manifest нельзя подставлять catalog names wireguard/xray или внутренние
server storage codes hy2_client/openvpn_client. Reference provider преобразует
последние в hy2_xray/openvpn до подписи.

Plaintext — deterministic CBOR: definite-length arrays, кратчайшие integer/length
encodings, byte strings, ASCII text, null и boolean. Формат массивов ниже
позиционный. `bstr` — байтовая строка, не строка Base64. Нельзя вместо этих
массивов шифровать `.conf`, `.ovpn`, VLESS URI или JSON движка.

Общие формы:

```text
endpoint hostname = [hostname_text, port]
endpoint literal  = [family(4|6), packed_address_bstr(4|16 bytes), port]
prefix            = [family, packed_address_bstr, prefix_length]
address           = [family, packed_address_bstr]
```

Port 1–65535. Hostname — canonical lowercase ASCII, 3–253 символа, с точкой
и хотя бы одной буквой; labels 1–63 символа без начального/конечного дефиса,
без завершающей точки. DNS-имя здесь допустимо: ограничение IPv4 относится
к печатному bootstrap-ключу, не к endpoint конфигурации VPN.

**WireGuard**:

```text
[version,
 [private_key_bstr32, listen_port, [interface_prefix...], [dns_address...], mtu],
 [peer_public_bstr32, preshared_bstr32_or_null, endpoint,
  [allowed_prefix...], persistent_keepalive_seconds]]
```

Version=2 для hostname endpoint, 1 для IP literal. Ключи ненулевые, listen port
и keepalive 0–65535, MTU 576–9000. Interface prefixes 1–8, DNS 1–4,
allowed prefixes 1–32; без дубликатов, у allowed prefixes host bits нулевые.
Encoded configuration ≤16384 байт.

Для **исполняемого** WireGuard/AmneziaWG-профиля staging policy дополнительно
требует MTU 1280–9000 и оба allowed default routes: `0.0.0.0/0` и `::/0`.
Нижняя граница 576 относится только к низкоуровневому codec. Адаптивная
маршрутизация российских назначений происходит на entry; локальный туннель
остаётся полным (`client:src/agent/ProtocolConfiguration.cpp:26`).

**AmneziaWG**:

```text
[version, bstr(encoded WireGuard array),
 [Jc,Jmin,Jmax,S1,S2,S3,S4,H1,H2,H3,H4]]
```

Version=1, если S3=S4=0, иначе 2. Jc 0–128, Jmin/Jmax 0–1280 и Jmin≤Jmax;
S1 0–1132, S2 0–1188, S3 0–1216, S4 0–1280. H1..H4 — различные ненулевые uint32.

**Hysteria2**:

```text
[1, endpoint, user_text, password_bstr, SNI_text,
 tls_mode, certificate_sha256_bstr32_or_null, mtu, exclude_lan_bool]
```

TLS mode=1: системная проверка, pin=null; mode=2: ненулевой 32-byte certificate
hash. Режима «не проверять TLS» нет. User `[A-Za-z0-9_.@-]{1,128}`, пароль
1–256 printable ASCII bytes; MTU 1280–9000.
`exclude_lan` должен быть true ровно для candidate.protocol с суффиксом `_lan`,
для остальных Hy2 codes — false.

**VLESS Reality**:

```text
[1, endpoint, UUID_bstr16, Reality_public_bstr32, SNI_text,
 short_id_bstr4_to8, fingerprint_enum, flow_enum, mtu]
```

Fingerprint: chrome=1, firefox=2, safari=3, edge=4, android=5, randomized=6.
Flow: xtls-rprx-vision=1, xtls-rprx-vision-udp443=2. MTU 1280–9000.
Это TCP+Reality, не произвольная конфигурация Xray.

**OpenVPN**, текущий issuer:

```text
[2, endpoint, transport_enum,
 CA_bstr, certificate_bstr, private_key_bstr,
 username_text_or_null, password_bstr_or_null, exact_server_CN_text, mtu,
 tls_auth_bstr_or_null, tls_crypt_bstr_or_null, direction_or_null]
```

Transport UDP=1/TCP=2. Username и password присутствуют парой. tls-auth и
tls-crypt взаимоисключающие; при tls-auth direction=1, без него direction=null.
MTU 1280–9000, encoded size ≤128 KiB. Проверяются CA chain, server EKU и
ожидаемый CN. Клиент читает legacy plaintext v1, но текущий issuer выдаёт v2.
Manifest transport udp должен соответствовать plaintext enum1,
tcp-tls — enum2. CA/certificate/private-key bstr содержат **ASCII PEM bytes**,
не DER: CERTIFICATE blocks и незашифрованный PRIVATE KEY/RSA PRIVATE KEY/
EC PRIVATE KEY, каждый PEM field 64–32768 байт. tls-auth/tls-crypt — ASCII
OpenVPN Static key V1 blocks 64–8192 байт с ровно 512 hex digits данных,
не raw 256 bytes. Username `[A-Za-z0-9_.@-]{1,128}`, password 1–256 printable
ASCII bytes; server CN `[A-Za-z0-9_.-]{1,253}` и не обязан быть DNS hostname.

Точные encoders/decoders и отрицательные ограничения:,,,,,
`client:src/agent/TypedProtocolConfigurations.cpp:568`.

<a id="renewal"></a>
## 10. Получение, продление и восстановление профиля

### 10.1 `GET /v1/profile`

Authorization и DPoP определяют устройство; device ID в query или body не нужен.
`200` возвращает непосредственно подписанный manifest и `ETag`, с Content-Type
`application/vnd.devour.profile+json`. `If-None-Match` позволяет ответить `304`
без тела. Сервер должен возвращать актуальный ETag; повторное чтение и `304`
не продлевают подписанный срок профиля.

Клиент объявляет текущую версию и boot context. Сервер обновляет schema2-профиль
по soft deadline, проверяя текущую подписку и право на кандидатов. Если фоновое
продление отложено, но кэш ещё пригоден, сервер может вернуть его с
`X-RB-Profile-Renewal: deferred`. Если пригодного результата нет —
`503 profile_renewal_unavailable` с Retry-After (обычно 30 секунд).

Для принудительного восстановления клиент передаёт вместе:
`If-None-Match`, `X-Devour-Profile-Refresh: required`,
`X-Devour-Profile-Min-Version: <positive uint64>` и текущий boot context.
Сервер не должен превращать требование обновления в бесконечный `304` старого
профиля. Подписанный новый результат проходит те же antirollback-проверки.

`partial-renewal-v1` — opt-in capability сервера; нельзя считать неполный набор
подготовленных кандидатов допустимым без согласования версии и инвариантов
конкретного клиента. Не заменяйте отказ выпуска недостоверным профилем.

### 10.2 `POST /v1/profile/reconcile`

```json
{
  "profile_id":"22222222-2222-4222-8222-222222222222",
  "reason":"cache_recovery",
  "last_accepted_version":42
}
```

Допустимые reason: `missing_candidate`, `credential_rotation`, `cache_recovery`,
`manual_repair`. Эффективный диапазон version — 1..2^64−1; хотя request model
допускает 0, service отвергает его. Profile должен принадлежать текущему
устройству и version должна совпасть с текущей серверной.

Ответ `202 application/json`:

```json
{"operation_id":"33333333-3333-4333-8333-333333333333","state":"accepted"}
```

Это принятие задания, не подтверждение исправления. Клиент далее получает
профиль. Отдельного публичного маршрута `/operations/{id}` в этом контракте нет.

### 10.3 `DELETE /v1/devices/{device_id}`

Отзывает собственное устройство текущей сессии. Тело отсутствует; нужны
Authorization, proof на точный DELETE path и Idempotency-Key.
Успех `200` с `{"operation_id":"<UUID>","state":"completed"}`.
Сервер в одной транзакции отзывает device, access tokens, refresh family и
профиль; удаление VPN-пиров ставит в очередь. State completed означает
завершение этой API-транзакции, а не подтверждение мгновенного удаления пиров
или остановки уже работающего offline-туннеля.
Отзыв другого устройства аккаунта использует отдельный POST endpoint ниже.

Права необходимо проверять снова при refresh, renewal и replay сессии. Сам
DELETE допускает восстановление своего закэшированного успешного ACK после
отзыва устройства. Старый cache
не должен восстанавливать отозванную сессию. Офлайн-профиль продолжает жить
только в пределах подписанного времени и локальной политики агента.

<a id="subscription"></a>
## 11. Выбор выхода и подписка

### 11.1 `GET /v1/exits`, `POST /v1/exits`

Ответ unsigned `application/json`, защищённый TLS/сессией:

```json
{
  "schema":3,
  "current":"de",
  "choose_entry":true,
  "choose_exit":true,
  "options":[
    {"code":"de","region":"de","label":"Germany","entries":["entry_a","entry_b"],"locked":false}
  ]
}
```

Это самостоятельный пример exits, не подписанный manifest.
`current` — code выбранного выхода либо `""`, если неизвестен. Options 1–16;
code `[a-z0-9_]{2,16}`, region — две lowercase буквы, label 1–64 символа без
control characters. Schema2 добавляет `entries` (1–16 уникальных code входов);
schema3 — обязательный `locked`. Выбор версии по `X-Devour-Client-Version`:
до 0.3.23/неизвестная версия → schema1; от 0.3.23 → schema2; от 0.3.26 → schema3.
В schema1 нельзя посылать entries/locked, в schema2 — locked.

POST содержит только `{"exit":"de"}`. Права проверяются сервером; locked
нельзя обойти ручным запросом. Изменение распространяется на все пиры устройства,
независимо от выбранного протокола входа. Повтор выбора уже выбранного выхода
безопасен; текущий сервер не использует присланный Idempotency-Key этого запроса.
`choose_entry=false`/`choose_exit=false` означает ограничения плана.
Любой `404` воспринимается клиентом как отсутствие этой возможности.

Клиентский [exits.schema.json](../contracts/exits.schema.json) пока описывает
**только schema1** и отстаёт от клиента. Текущий schema1–3 контракт находится
в `contracts/exits.schema.json`; пример schema3 выше
проверяется по нему, а приём клиентом подтверждается парсером.

### 11.2 Общая оболочка дополнительных подписанных ресурсов

Дальнейшие разделы используют обычную подпись `devour-json-v1`:

```text
kind, schema, audience, version,
source_revision, source_publication_version,
issued_at, expires_at,
<resource-specific top-level fields>, signature
```

Для runtime-ресурсов devices/pairing/diagnostics/subscription/locations source
counters равны 0; version положительная, ≤2^53−1. Audience зависит от ресурса:
обычно UUID устройства, для pairing — UUID pairing, для global policy/status —
`devour`. Общий предел этих runtime envelopes >0 и ≤86400 секунд;
locations имеет более строгий предел 60 секунд (раздел 14.1). Истечение outer
envelope не совпадает с внутренним сроком подписки, pairing или ticket.
Policy/notices имеют собственные source counters, описанные ниже.

Успешные signed GET: `200 application/json` и strong ETag:
`"` + lowercase SHA256 **канонического полного подписанного документа** + `"`.
`304` обязан иметь пустое тело, нулевую/отсутствующую declared length и точно
тот ETag, который клиент прислал. Клиент пересчитывает digest для `200`.
Обычные profile ETag имеют отдельный, менее строгий HTTP-парсер; для новых
ресурсов не копируйте эту поблажку. `304` не обновляет подписанный срок.

Предел signed response у текущего generic клиента: notices 768 KiB, devices
256 KiB, остальные такие ресурсы 64 KiB. `404` означает отсутствие ресурса,
а не разрешение довериться unsigned замене. Без свежего подписанного ответа
клиент должен учитывать истечение кэша.

### 11.3 `GET /v1/subscription`, legacy schema1

Отсутствующий `X-RB-Subscription-Schema` либо значение `1` выбирает unsigned
schema1. Ответ:

```json
{
  "schema":1,
  "plan":{"title":"Example plan","titles":{"ru":"Пример тарифа","en":"Example plan"}},
  "expires_at":"2027-01-01T00:00:00Z",
  "auto_renew":false,
  "traffic":{"used_bytes":1024,"limit_bytes":null,"device_used_bytes":512},
  "as_of":"2026-10-22T00:00:00Z"
}
```

Title 1–64 символа без C0/DEL; titles — 1–8 двухбуквенных locale keys.
Counters 0..2^53−1, limit=null означает unlimited; числовой limit должен быть
положительным. Producer ограничивает ответ 2048 байт; клиент принимает до 4096.
`404` скрывает панель подписки. Схема:
[subscription.schema.json](../contracts/subscription.schema.json).

### 11.4 Подписанная schema2

Запрос содержит `X-RB-Subscription-Schema: 2`. Ответ common envelope с
`kind:"devour-subscription"`, `schema:2`, audience=device UUID,
header `X-RB-Subscription-Version` и единственным payload `subscription`:

```text
subscription: {
  plan: {title_b64, titles_b64:{ru|en|zh|fr|de:base64_utf8,...}},
  expires_at, grace_until, entitlement_state, auto_renew,
  renew_url, device_limit,
  traffic:{used_bytes,limit_bytes,device_used_bytes}, as_of
}
```

Все перечисленные ключи обязательны. `grace_until`, `renew_url`, `device_limit`
могут быть null. Entitlement: `active|grace|suspended`. Device limit 1–32, если
не null. Titles map 1–5 локалей; текст standard Base64 UTF-8, не base64url.
Outer expiry определяет свежесть документа, inner expiry/grace — состояние
прав; наличие активной надписи в кэше не заменяет server-side entitlement.

Для согласованного состояния клиента subscription.as_of должен равняться
outer issued_at. Ненулевой grace_until строго позже expires_at. Для active
as_of<expires_at; для grace expires_at≤as_of<grace_until. Suspended может
означать административную блокировку до истечения. Правильная подпись сама
не делает несогласованные данные свежими; клиент отключает зависящие от них
действия (`client:src/client/ClientSubscription.cpp:107`).

**Ограничение текущей реализации:** renew_url допускает null или только
`https://t.me/<botname>?start=topup<suffix>`, где query соответствует
`^start=topup[A-Za-z0-9_-]{0,59}$`. Произвольный сайт оплаты не принимается.
Оператор может оставить null. Для универсального checkout требуется отдельное
согласованное изменение клиента/контракта; это не решается другим JSON URL.

Другой schema header → `400 unsupported_subscription_schema`; выключенная
schema2 → `404 subscription_schema_unavailable`; временная недоступность
provider → `503 subscription_unavailable` с Retry-After 60.

<a id="devices"></a>
## 12. Устройства, pairing и диагностика

### 12.1 Список и переименование устройств

`GET /v1/devices` → common envelope `kind:"devour-devices"`, schema1,
audience=actor device UUID; payload `devices:{as_of,device_limit,devices:[...]}`.
Header `X-RB-Devices-Version`. Device limit 1–32; inventory максимум 256 строк
с уникальными UUID. Каждая строка имеет все поля:

```text
id, kind, name_b64, platform, app_version, os_version,
last_api_seen_at, last_connected_at, traffic,
can_rename, can_revoke, state
```

Kind `devour|subscription`, state `active|revoked|observed`.
Platform `windows|android|ios|macos|linux|unknown`. Версии, observation timestamps
и traffic могут быть null; timestamp не позже `as_of`.
Traffic null или `{used,total}`, used 0..2^53−1, total null или 0..2^53−1;
эталонная выдача использует total=null для общего лимита тарифа.
Строка subscription — наблюдаемая, не управляемое приложение: state=observed,
нет connected timestamp/traffic, can_revoke=false и can_rename=false.

`PATCH /v1/devices/{device_id}` принимает `{"name":"Мой ноутбук"}` (≤1024 байт)
и возвращает **весь подписанный inventory**, а не одну строку. Имя нормализуется
NFC; эффективный предел 1–32 codepoints и ≤128 UTF-8 bytes, не пустое/пробельное,
без Unicode category C и line/paragraph separators. В ответе name_b64 —
canonical standard Base64 этих UTF-8 bytes.

Некорректное нормализованное имя → `400 invalid_device_name`; нарушение
формы/типа/длины request model → `400 invalid_request`. Чужой/неактивный/неизвестный
target → `404 device_not_found`. Отсутствующая account capability →
`404 resource_unavailable`.

### 12.2 Отзыв другого устройства

`POST /v1/devices/{device_id}/revoke`, тело `{}` (≤128 байт), session и
Idempotency-Key. `202` возвращает common signed envelope
`kind:"devour-device-operation"`, payload
`operation:{operation_id,device_id,state:"accepted"}`.
Это приём операции, не подтверждение завершённой очистки peers.
Свой device ID на этом endpoint → `409 self_revoke_requires_delete`;
собственный отзыв выполняется DELETE из раздела 10.

### 12.3 Pairing без существующей сессии

Выдача pairing code и одобрение владельцем выполняются вне публичного Client API.
Оператор может реализовать их своим каналом. Публичные три маршрута используют
proof ключом будущего устройства, без Authorization. Отсутствующая capability
возвращает `404 pairing_unavailable`.

`POST /v1/pairing/claim` принимает ≤4096 байт:
`code`, `device_signing_jwk`, `device_encryption_public_key`, `encryption_key_id`,
`platform`, `app_version`. Code ровно 40 `[A-Z0-9]`; другие поля как enrollment.
Нужен Idempotency-Key. Claim proof nonce:

```text
lowercase_hex(SHA256(ASCII("pairing-claim-v1:") ||
  ASCII(sorted_compact_JSON(exact_claim_body))))
```

`200`: common envelope kind=`devour-pairing`, schema1, audience=pairing UUID;
payload `pairing:{pairing_id,challenge_id,state,nonce,fingerprint,expires_at,as_of}`.
Fingerprint — thumbprint signing JWK (43 base64url symbols). State:
`claimed|approved|rejected|consumed|blocked`.

`GET /v1/pairing/{pairing_id}`: proof подписывается тем же device key,
nonce берётся из pairing; поддерживаются ETag/304 и `X-RB-Pairing-Version`.
Поллинг должен учитывать срок, состояние и задержки, без частого безусловного
повтора. Само значение consumed не доказывает успешную выдачу VPN-профиля.

`POST /v1/pairing/{pairing_id}/complete`: тело `{}`, Idempotency-Key,
device proof с pairing nonce, при необходимости boot headers. Complete доступен
для approved/consumed. Ответ содержит все поля enrollment completion и
**обязательный** `pairing_receipt` — подписанный common envelope
kind=`devour-pairing-completion`, audience=pairing UUID, payload:

```text
completion:{pairing_id,challenge_id,operation_id,device_id,profile_id,
            request_sha256,grant_sha256,manifest_sha256,fingerprint,as_of}
```

Hash values — lowercase SHA256 hex. `manifest_sha256` — hash канонического
полного signed_manifest. `grant_sha256` — непрозрачная привязка выбранного
сервером разрешения. `request_sha256` вычисляется так:

```text
SHA256(ASCII("pairing-completion-v1:") || ASCII(sorted_compact_JSON({
  idempotency_key, pairing_id, fingerprint, grant_sha256
}))).hexdigest()
```

Receipt связывает конкретный request и выбранный manifest/получателя; нельзя
просто приложить произвольную ранее подписанную pairing-запись. Неизвестный,
истёкший или уже недоступный code обычно → `410 pairing_unavailable`;
конфликт reservation → `409`. Текущий claim limit 6/300 секунд на fingerprint.

### 12.4 Агрегированный статус

`GET /v1/status`: signed `devour-status`, schema1, audience=`devour`,
общие version/source/time/signature поля; payload лежит **на верхнем уровне**:
`as_of`, `services`. Header `X-RB-Status-Version`.

Services — ровно десять упорядоченных `{role,protocol,state}`:
role entry, затем exit; для каждой роли протоколы
wireguard, amneziawg, vless, hysteria2, openvpn в этом порядке.
State `UP|DEGRADED|DOWN|UNKNOWN`. Устаревший health sample превращается в UNKNOWN;
ответ не продлевает свежесть sample. Здесь нет адресов узлов/пользователей.

### 12.5 Добровольная диагностика

`POST /v1/diagnostics` (≤32768 байт, JSON depth≤4) требует session,
Idempotency-Key и **`consent:true`**. Точные поля:

```text
schema:1, consent:true, platform, app_version, protocol,
checks:[{stage,result,error,duration_ms},...],
counters?:{tx_bytes?,rx_bytes?,switches?}
```

Platform: windows/android/ios/macos/linux/unknown. Protocol на этом endpoint
пока только wireguard/amneziawg/none. Checks ≤12, stage dns/entry/exit/connectivity/api;
result ok/failed/timeout/skipped; error none/dns_failed/entry_unreachable/
exit_unreachable/timeout/api_unavailable/protocol_error; duration_ms 0–300000.
Byte counters 0..2^53−1, switches 0..1000000. Свободный текст, IP, конфигурации,
логи с credential и дополнительные поля не входят в контракт.

`201`: signed kind=`devour-diagnostics-ticket`, audience=device UUID,
payload `diagnostics:{ticket,expires_at,as_of,request_sha256}`.
Ticket соответствует `RB-[A-Z0-9]{12,32}`, срок хранения ticket ≤7 дней;
outer signed receipt имеет собственный срок (producer сейчас 60 секунд).
Request digest — lowercase SHA256 канонического compact ASCII JSON:
`{kind:"devour-diagnostics-request",version:1,package:<body>,idempotency_key:<header>}`.

Неверный пакет на HTTP model boundary → `400 invalid_request`; malformed JSON
или дубликаты → `invalid_json`, превышение размера → `request_too_large`.
Defensive service validation также может вернуть `400 invalid_diagnostics`.
Текущая quota 3/device и 10/account в сутки UTC → `429 diagnostics_daily_limit`.
Клиент не делает автоматические
повторы этой мутации. Отсутствующая возможность → `404`.

<a id="metadata"></a>
## 13. Настройки, уведомления и обновления

### 13.1 `GET /v1/client-config`

Common envelope kind=`devour-client-config`, schema1, audience=`devour`.
Source revision и publication version положительные и равны друг другу;
runtime version также положительная. Header `X-RB-Config-Version`.
Поля payload **верхнего уровня**:

```text
min_version, recommended_version, blocked_versions,
flags, api_endpoints, support, update, ttl_s,
update_feed?
```

`ttl_s` 60–86400; документ не живёт дольше TTL. Flags — map
`{flag_name:{on:boolean,rollout_pct:0..100}}`; bucket устройства вычисляется из
SHA256 канонического device UUID modulo 100. Это управление возможностями UI,
не разрешение Premium в обход сервера.

`api_endpoints`: `{url:<HTTPS origin>,prio:0..1000,pin:<SPKI pin>}`.
Pin — `sha256/` + standard Base64 SHA256 DER SubjectPublicKeyInfo.
Origins используются только после проверки подписи policy.
`support` ровно `{tg:<URL|null>,web:<URL|null>}`. Оба URL должны быть безопасными
HTTPS; tg — только `t.me/<botname>` с ASCII username 5–32 символа, начальная
буква, остальные буквы/цифры/underscore. Произвольный HTTPS URL в tg недопустим.
`update` null либо legacy `{version,urls,sha256,release_claim}`, где отдельная
подпись release authority не заменяется подписью policy.

Необязательный `update_feed`: отсутствует/null или
`{url,page_url,redirect_origins}`. HTTPS URLs для публичных адресов, максимум
четыре уникальных redirect origins. Это разрешение источников обнаружения
обновлений; оно не даёт API-оператору права подписывать исполняемые файлы.
Отсутствие policy → `404 policy_unavailable`.

Точный дополнительный контракт:
`contracts/client-config.schema.json`;
проверки,.

### 13.2 `GET /v1/notices`

Без query выбирается ru; допустим единственный query `locale=ru|en|zh|fr|de`.
Для hi/es UI может использовать серверный fallback; эти значения не допустимы
в query. DPoP `htu` исключает query, а выбранная locale подписана в документе.

Common envelope kind=`devour-notices`, schema1, audience=device UUID,
положительные source counters согласно publisher, поля `locale`, `notices`;
header `X-RB-Notices-Version`. До 64 записей с уникальными id. Строка:

```text
id, revision, starts_at, ends_at, severity, text_b64, target, action
```

Severity info/warning/critical; starts_at<ends_at. Text — canonical standard
Base64 обычного UTF-8 текста, ≤2000 codepoints/8000 UTF-8 bytes.
Target ровно `{entries:[],exits:[],protocols:[],app_lt:null|semver}`.
Action null или `{kind:"open_url",url:<safe HTTPS URL>}`.
Ни текст, ни action не являются командами для приложения.
Отсутствие → `404 notices_unavailable`, недоступность provider →503/retry60.

### 13.3 Отдельная лента обновлений

Feed — анонимный HTTPS GET по подписанной policy, не маршрут `/v1`.
Он возвращает **`devour-update-release` schema2**, а не GitHub API JSON.
Предел 64 KiB, 20 секунд, максимум три redirect на исходный либо разрешённые
policy origins. Проверяются public-safe адреса после DNS resolution.

Release имеет точные поля:

```text
kind,schema,audience,release_seq,version,channel,platform,arch,
issued_at,expires_at,artifact,urls,rollout,compatibility,notes,rollback,signature
```

Audience=`devour-windows-update`, platform=windows, arch=x64,
channel=stable/canary. Artifact:
`{type:"msi",filename,size,sha256,product_code,upgrade_code,product_version}`;
size≤200 MiB, version=product_version, UpgradeCode должен совпасть со сборкой.
Validity≤30 дней, urls — 1–8 уникальных HTTPS download URLs.
Rollout `{namespace,pct}`. Compatibility задаёт min_installed_version и
совместимые версии ipc/protection_store/session_journal/awg_engine/
allowed_sids_store, а также три запрета unsafe cleanup/release/pause.
Текущие значения: ipc=6, protection_store=2, session_journal=1,
allowed_sids_store=1, awg_engine=4 или 5; strict_pause_required,
strict_protection_release_required, unsafe_cleanup_required — все false.
Rollback `{allowed,target_version,reason}`; notes ровно ru/en.

Точная схема:
[update-release-manifest-v2.schema.json](../contracts/update-release-manifest-v2.schema.json).
Требуется **независимый** доверенный update signing key. Release sequence и
unsigned hash защищены от отката/подмены с тем же номером. Текущий discovery
показывает предложение и ссылку на страницу; проверка policy не разрешает
автоматическую установку. Ограничение пункта 08: проверка зависит от свежей
policy, а карточка пока не сохраняется между запусками. Реализованный парсер
также требует ASCII значений notes: запись кириллицы через JSON `\u` не
обходит проверку уже декодированной строки. Русские release notes в этом
формате требуют отдельного исправления.

<a id="extensions"></a>
## 14. Дополнительные transport/ruleset-ресурсы

Эти возможности не обязательны для базового подключения. Форматы существенно
шире базового API; для их реализации нужны соответствующие строгие схемы
server repository, перечисленные здесь. Не объявляйте capability, если её
семантика не реализована. Отсутствие расширения возвращайте как предусмотренный
404; не выдавайте частично заполненный успешный документ.

### 14.1 Локации

`GET /v1/locations` требует `X-RB-Locations-Capabilities: locations-v1`.
Без него/при отключении → `404 locations_unavailable`. Signed
kind=`devour-locations`, schema1, audience=device UUID, source counters=0;
дополнительно top-level `as_of,ui_policy_revision,current,choose_entry,choose_exit,
recommended,locations`.

Срок locations строго `0 < expires_at-issued_at <= 60 seconds`, as_of=issued_at,
choose_entry=choose_exit.

Current — ID или null; recommended до трёх доступных ID; locations 1–16.
Каждая строка:
`{location_id,country_iso2,city_key,label_en,locked,lock_reason,upgrade_url,
health_hint,load_hint,latency_hint}`.
Lock reason null/premium_required/managed_by_plan/temporarily_unavailable;
health/load пока `UNKNOWN`, latency=null. Endpoint выбора остаётся POST exits.

**Ограничение расширения:** текущий контракт имеет закрытый список семи
географических ID (`ams,dk,mia,pol,ru,ru_msc,ru_nsk`) и соответствующих labels,
а upgrade_url допускает только Telegram bot URL без query. Это не список fleet
hosts и не произвольный каталог географии. Оператор с другими направлениями
может использовать базовый exits; для расширения locations нужен новый
совместимый контракт. Основания:
`contracts/locations.schema.json`,,.

### 14.2 Transport policy/control

`GET /v1/transport-policy`, `GET /v1/transport-control`: session, ETag,
`X-RB-Transport-Capabilities`. Распознаваемые comma-separated tokens:
`transport-policy-v1`, `protected-probes-v1`, `transport-profiles-v1`;
первый обязателен, пробелы вокруг tokens допустимы, дубликаты/неизвестные запрещены.
Signed kinds `devour-transport-policy`/`devour-transport-control`, schema1,
audience=device UUID, version headers `X-RB-Transport-Policy-Version` и
`X-RB-Transport-Control-Version`.

Baseline policy payload: mode/control_version/kill_switches; расширенный
вариант добавляет profile_ref/classes/profiles/bindings/winner_memory/delivery_check.
Bindings ссылаются на уже разрешённые manifest candidates: не выдают новые
VPN-ключи/маршруты. Capability отсутствует/клиент не допущен →404
transport_unavailable; malformed →400 invalid_transport_capabilities;
остановка/нездоровое состояние →503 transport_stopped. Reference server
дополнительно ограничивает публикацию canary-группой.

Нормативные extension-схемы:
`contracts/transport-policy.schema.json`,
`contracts/transport-control.schema.json`.
Семантика:,.

### 14.3 Rulesets и assets

`GET /v1/rulesets/{name}`: name только `ru-direct`, `blocked-only`, `stop`.
Для non-stop нужны `X-RB-Ruleset-Capabilities` с tokens
`ruleset-ports-v1,ruleset-learned-ip-v1`, а в daily mode также
`ruleset-daily-learned-v1`. В отличие от transport tokens, нельзя добавлять
пробелы, дубликаты или неизвестные значения.

Signed metadata: schema1, audience=`devour`, `X-RB-Ruleset-Version`;
kind зависит от обычного/daily/control варианта. В нём указаны digest и
параметры проверяемого содержимого. Capability/eligibility отсутствует →
404 ruleset_unavailable; provider недоступен →503 с Retry-After 60.

`GET /ruleset-assets/{digest}` требует session/DPoP; digest ровно 64 lowercase
hex, проверяется SHA256 **реальных байтов**. Range-запрос запрещён (400).
Strong ETag равен quoted digest; 304 без тела. Это единственное описанное
исключение из no-store: `Cache-Control: private,max-age=31536000,immutable`,
`Vary: Authorization,DPoP`. URL ресурса не является разрешением обходить auth.

Extension-контракты и реализация:,,. Детальные policy/asset schemas:
`contracts/ruleset.schema.json`,
`contracts/ruleset-daily.schema.json`,
`contracts/ruleset-stop.schema.json`,
`contracts/ruleset-release.schema.json`,
`contracts/ruleset-port-shard.schema.json`,
`contracts/ruleset-learned-ip-shard.schema.json`.
Базовый API не требует их выдачи.

<a id="errors"></a>
## 15. Ошибки, версии и проверка совместимости

### 15.1 Problem JSON

API использует media type `application/problem+json`, см.
[Problem Details, RFC 9457](https://www.rfc-editor.org/rfc/rfc9457),
со строгим профилем полей приложения:

```json
{
  "type":"https://api.operator.example/problems/request_in_progress",
  "title":"Request is already in progress",
  "status":409,
  "code":"request_in_progress",
  "request_id":"11111111-1111-4111-8111-111111111111",
  "retry_after_sec":1
}
```

Первые пять полей обязательны. Status совпадает с HTTP status; request_id —
с запросом/ответным заголовком. Type принадлежит оператору, клиент не требует
домен эталонного сервиса. Title не используется как enum.
Optional `retry_after_sec` 0..86400 сопровождается `Retry-After`;
для `401 clock_skew` допустим integer `server_time` (Unix seconds).
Не добавляйте произвольные detail/trace/stack/credential поля: старые клиенты
проверяют состав объекта строго. Ответы ошибок не должны содержать секреты.

| HTTP / code | Значение и реакция |
|---|---|
| 400, ошибки запроса/заголовков/JSON | Исправить запрос; не повторять бесконечно |
| 401 `invalid_access_token` | Обновить сессию через действующий refresh |
| 401 `invalid_refresh_credential`, `refresh_reuse_detected` | Не повторять старый credential как новую операцию; нужна корректная recovery/повторная активация |
| 401 `invalid_dpop_proof`, `dpop_replay` | Неверное доказательство либо повтор jti; исправить proof, сохранять логическую операцию |
| 401 `clock_skew` | Проверить связанное server_time; новый proof с исправленным временем |
| 404 capability/resource unavailable | Скрыть только необязательную функцию; не понижать доверие |
| 404 `profile_not_found`, `device_not_found` | Ошибка конкретного ресурса, не глобальное отсутствие всех функций |
| 409 `idempotency_conflict` | Один key использован для разных запросов |
| 409 `request_in_progress` | Ожидать, затем повторить ту же операцию |
| 409 `stale_operation` | Результат старой операции уже вытеснен; не принимать старые credentials |
| 409 `profile_mismatch` | Пересинхронизировать профиль/версию |
| 409 `access_key_bound`, `device_limit_reached` | Ограничение прав/слотов; повторы не обходят его |
| 410 `challenge_unavailable` | Challenge истёк/отозван/недоступен |
| 426 `client_upgrade_required` | Нужен совместимый клиент |
| 429 | Rate limit/quota, соблюдать Retry-After |
| 503 `recovery_required`, `profile_renewal_unavailable` | Временное восстановление/renewal, повтор по задержке |
| 500/прочие 5xx | Недоступность сервера, ограниченный backoff |

У provisioning-отказа заголовок `X-RB-Provisioning-Reason` уточняет причину без
ломающего расширения старого problem body: `subscription_inactive`,
`plan_quota_exhausted`, `no_routes`, `provisioning_pending`,
`provisioning_unavailable`, `profile_identity_changed`,
`profile_policy_unavailable`, `session_restore_pending`.
Первые три не следует превращать в вечный фоновый provisioning loop даже при
совместимом 503. Клиент умеет считать plain/HTML 429/5xx временным отказом proxy,
но семантические запреты должны приходить в привязанном problem JSON.

### 15.2 Независимые версии

| Значение | Что версионирует |
|---|---|
| `/v1` | HTTP API namespace |
| Access key marker 2 | Печатное кодирование bootstrap |
| Manifest schema 1/2 | Поля JSON и временную модель |
| Manifest version | Изменение содержимого одного profile ID |
| Manifest epoch | Эпоху credentials, независимую от content version |
| Local agent protocol 5/6 | В том числе формат HPKE AAD |
| config_envelope version 1 | Формат ciphertext envelope |
| CBOR version | Формат конкретного protocol plaintext |
| Subscription schema 1/2, exits schema 1/2/3 | Формат конкретного HTTP-ресурса |
| Resource version/source counters | Antirollback и публикацию отдельного ресурса |
| Release schema2/release_seq | Формат/порядок обновлений приложения |

Нельзя определять поддержку schema только по строке `/v1`. Сохраняйте старые
request/response формы для клиентов 0.3.x/0.4.x, переключайте дополнительные
поля по явному capability/version. Эталонные gates: AmneziaWG от 0.3.40,
partial-renewal от 0.3.46, Xray от 0.3.50, Hysteria2 от 0.3.51, OpenVPN от
0.3.52, independent candidates от 0.3.53; server feature flags могут дополнительно
отключать публикацию. Основание:.

### 15.3 Проверка сторонней реализации

Перед подключением пользователей оператор проверяет в изолированном окружении:

1. Access-key v2 проходит общие test vectors, corruption/padding проверки.
2. Ключи доверия/TLS независимо установлены в сборке. Недоверенная
   public-configuration не меняет их.
3. Challenge→complete→profile проходит для настоящего client parser с двумя
   fault domains; recipient/device/boot proof связаны правильно.
4. Подпись, canonical bytes, HPKE AAD и CBOR совпадают с межъязыковыми векторами;
   изменение каждого связанного поля ломает проверку.
5. Новый DPoP принимается; replay, чужие key/token, неправильный origin/method,
   duplicate JSON, stale clock и лишние поля отвергаются.
6. Refresh ротируется; потерянный ответ восстанавливается прежней операцией;
   used credential с новой операцией не восстанавливает семейство.
7. ETag/304 не продлевает TTL; renewal даёт новую version; expired/rollback/
   equivocation/понижение epoch не принимаются.
8. Недействующая подписка, Premium-ограничения и revocation действуют на сервере
   и не обходятся ручными запросами. Принятое задание не маскируется под
   завершённую работу.
9. Необязательные 404 корректно скрывают функции; новые fields/schema не
   отправляются старым клиентам без согласования.

Репозиторные контрольные точки:,,,,
`client:tests/unit/ManifestTrustTests.cpp:1`,
`client:tests/unit/EnrollmentLifecycleTests.cpp:1`.
Прогон этих тестов проверяет код/контракты, но не сертифицирует внешний backend,
доставку пакетов, provisioning или работу реального VPN-туннеля.

<a id="sources"></a>
## 16. Карта исходников и стандартов

Префикс `client:` обозначает этот репозиторий. Число после пути — строка
в снимке 2026-10-22; при дальнейших правках строки могут сместиться.

| Область | Основные точки |
|---|---|
| Сессии, enrollment, renewal | `client:src/client/EnrollmentLifecycle.cpp:1181` |
| Реальные клиентские HTTP-запросы | `client:src/client/QtNetworkClientApi.cpp:2600` |
| Runtime/trust/lifecycle | `client:app/ConfiguredClientLifecycleRuntime.cpp:370`, `client:app/ClientLifecycleController.cpp:1` |
| Access keys/DPoP | `client:src/client/AccessKey.cpp:519` |
| Profile signature/AAD | `client:src/profile/ManifestParser.cpp:537`, `client:src/agent/CredentialEnvelope.cpp:742` |
| Subscription | `client:app/SignedSubscriptionRuntime.cpp:1` |
| Policy/notices | `client:app/SignedClientMetadataRuntime.cpp:184` |
| Update feed | `client:app/ClientUpdateDiscoveryController.cpp:338`, `client:src/client/UpdateReleaseManifest.cpp:100` |

Официальные стандарты поясняют primitives, но не заменяют описанные выше
ограничения приложения: [DPoP RFC 9449](https://www.rfc-editor.org/rfc/rfc9449),
[HPKE RFC 9180](https://www.rfc-editor.org/rfc/rfc9180),
[Problem Details RFC 9457](https://www.rfc-editor.org/rfc/rfc9457).
Криптографические параметры, custom canonicalization и точные AAD/CBOR
layout берутся из соответствующего кода и проверяемых test vectors.

