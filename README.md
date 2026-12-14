<p align="center">
  <img src="docs/dragon-blue.png" width="360" alt="WGTW dragon logo">
</p>

# WGTW WireGuard TurnWire

**Free and open-source VPN client and server**

**Free and open-source VPN client for macOS, plus the server side.** Your
WireGuard VPN traffic gets disguised as ordinary video-call traffic: VK's own
call relays — the servers that carry VK video calls — carry your encrypted
VPN packets instead. To your network, it looks like you're just on a call. To
WireGuard, nothing changes at all: same encryption, same keys, same security
as a normal WireGuard tunnel, because it *is* one.

The app is free, but it's self-hosted — you'll need your own VPS (a couple of
bucks a month) and a call invite for the relay credentials. The relay never
sees anything readable — only encrypted packets shaped like call media. Your
exit is your own server, not somebody else's.

![WGTW for macOS](docs/screenshots/connected.png)

## How it works (short version)

I grab temporary relay credentials from a call invite, rent a bunch of relay
lanes, wrap every WireGuard packet in a call-media envelope, and stream them
through those lanes to my server. The server unwraps them and feeds the real
WireGuard peer. Packets come back the same way.

If you want the actual detail — packet paths, components, the probe
supervisor, credential pooling — read
[docs/architecture.md](docs/architecture.md).

## Getting started

Three things: this app on a Mac (macOS 26+), a small Linux server with a
public IP, and a call invite for the relay credentials.

```sh
cmake -S tools/wgtw_operator/native -B build/native -DCMAKE_BUILD_TYPE=Release
cmake --build build/native --target wgtw_mac_operator wgtw_mac_helper
tools/wgtw_mac_app/build_wgtw_app.sh build/mac-beta build/native/wgtw_mac_operator
tools/wgtw_mac_app/package_wgtw_beta.sh build/mac-beta/WGTW.app build/mac-beta/WGTW-0.1.3-beta.dmg
```

Server setup, profile preparation, and the full walkthrough live in
[tools/wgtw_mac_app/ACCEPTANCE-RUNBOOK.md](tools/wgtw_mac_app/ACCEPTANCE-RUNBOOK.md).
Fair warning: you should be comfortable with a terminal — the server needs
an operator.

## Speed

It's a VPN over shaped relay lanes, so throughput depends on how many lanes
you run and how good your network's route to the relays is. Real numbers from
my own use (they vary a lot with time of day, endpoint and network):

| Setup | Download | Upload |
|---|---|---|
| 30 lanes, Nov CLI build | 43.8 Mbps | 26.6 Mbps |
| 60 lanes, Nov CLI build | 36.7-52.9 Mbps | 18.4-27.7 Mbps |
| 60 lanes, Nov CLI build (best) | 51.7 Mbps | 70.9 Mbps |
| 30 lanes, Dec app build, home Wi-Fi | 14.7 Mbps | 46.8 Mbps |
| 60 lanes, Dec app build, home Wi-Fi | 9.6 Mbps sustained over a 1 GB pull | — |
| 60 lanes, Dec app build, good window | 64.7 Mbps | 68.9 Mbps |

Earlier November CLI runs generally measured faster downloads than the
December app runs on the same home Wi-Fi; the client path is the same, and the
difference tracked the network route and time of day.

The full table with context is in [docs/benchmarks.md](docs/benchmarks.md).

## What I'm working on

Right now I'm building a **Windows 11 client** and an **Android client**.

## Want to help? (iOS)

I'd love to ship an iOS client too, but Apple requires a paid developer
account (or an organization account) to distribute VPN apps. If you know a
clean way to get this done officially — or you're part of an organization
that could help — that information would be amazing. Reach out at
**blagoevski.dimitar25@gmail.com**.

## Honest limits

- One client per server deployment, and the server needs an operator.
- The tunnel is IPv4-only. IPv6 and DNS don't go through it yet, and there's
  no kill switch (disable IPv6 while connected).
- The relay sees *that* you're talking and packet sizes — never the content.
- VK rate-limits and shapes its relays. Reconnect bursts can trip flood
  control (wait a bit and retry), and each relay lane is speed-shaped, so
  total speed scales with the lane count.
- Not security-audited. WireGuard's crypto is untouched, but I haven't had
  this formally reviewed.

More detail in [docs/benchmarks.md](docs/benchmarks.md).

## A huge thanks to these projects — they have been a great help

- **[CSQTT](https://github.com/amurcanov/csqtt)** — their architecture helped
  me plan mine, and a lot of walls I hit, I solved with their help.
- **[vk-turn-proxy](https://github.com/cacggghp/vk-turn-proxy)** by cacggghp —
  the DTLS-based relay tunnel this whole family grew from.
- **[vk-turn-proxy-macos](https://github.com/genkauzen/vk-turn-proxy-macos)** —
  their client answered a lot of my "how do I fix this" questions.
- **[vk-turn-proxy-ios](https://github.com/anton48/vk-turn-proxy-ios)** —
  same here; their docs and worker handling saved me hours.

And of course **[WireGuard](https://www.wireguard.com/)** — the actual VPN.
WGTW just carries its packets.

## License

[MIT](LICENSE). Third-party projects keep their own licenses.

---

# WGTW WireGuard TurnWire — Русский

**Бесплатный open-source VPN клиент и сервер**

**Бесплатный open-source VPN-клиент для macOS плюс серверная часть.** Трафик
вашего WireGuard-VPN маскируется под обычный трафик видеозвонков: ретрансляторы
звонков VK — те самые серверы, через которые идут видеозвонки VK, — переносят
ваши зашифрованные VPN-пакеты. Для вашей сети это выглядит как обычный звонок.
А для WireGuard вообще ничего не меняется: то же шифрование, те же ключи, та
же безопасность обычного WireGuard-туннеля — потому что это и есть
WireGuard-туннель.

Приложение бесплатное, но self-hosted — понадобится свой VPS (пара долларов в
месяц) и приглашение для учётных данных ретрансляции. Ретранслятор не видит
ничего читаемого — только шифрованные пакеты, по форме похожие на медиа
звонка. Ваш выход — ваш собственный сервер, а не чужой.

## Как это работает (коротко)

Я получаю временные учётные данные ретрансляции из файла приглашения, арендую
набор ретрансляционных линий («hooks»), заворачиваю каждый пакет WireGuard в
медиа-конверт и отправляю их через эти линии на мой сервер. Сервер
распаковывает их и передаёт настоящему WireGuard-пиру. Обратные пакеты
возвращаются тем же путём.

Хотите подробности — пути пакетов, компоненты, супервизор проб, пул
учётных данных? Читайте [docs/architecture.md](docs/architecture.md).

## Начало работы

Нужны три вещи: это приложение на Mac (macOS 26+), небольшой Linux-сервер где
угодно с публичным IP и приглашение для учётных данных ретрансляции.

```sh
cmake -S tools/wgtw_operator/native -B build/native -DCMAKE_BUILD_TYPE=Release
cmake --build build/native --target wgtw_mac_operator wgtw_mac_helper
tools/wgtw_mac_app/build_wgtw_app.sh build/mac-beta build/native/wgtw_mac_operator
tools/wgtw_mac_app/package_wgtw_beta.sh build/mac-beta/WGTW.app build/mac-beta/WGTW-0.1.3-beta.dmg
```

Настройка сервера, подготовка профиля и полное руководство — в
[tools/wgtw_mac_app/ACCEPTANCE-RUNBOOK.md](tools/wgtw_mac_app/ACCEPTANCE-RUNBOOK.md).
Честное предупреждение: нужно дружить с терминалом — серверу нужен оператор.

## Скорость

Это VPN поверх лимитируемых ретрансляционных линий, поэтому скорость зависит
от числа линий и качества маршрута от вашей сети до ретрансляторов. Замеры из
моего собственного использования (сильно зависят от времени суток, сервера
замера и сети):

| Конфигурация | Загрузка | Отдача |
|---|---|---|
| 30 линий, ноябрьская CLI-сборка | 43,8 Мбит/с | 26,6 Мбит/с |
| 60 линий, ноябрьская CLI-сборка | 36,7-52,9 Мбит/с | 18,4-27,7 Мбит/с |
| 60 линий, ноябрьская CLI-сборка (лучшее) | 51,7 Мбит/с | 70,9 Мбит/с |
| 30 линий, декабрьская app-сборка, домашний Wi-Fi | 14,7 Мбит/с | 46,8 Мбит/с |
| 60 линий, декабрьская app-сборка, домашний Wi-Fi | 9,6 Мбит/с стабильно на 1 ГБ | — |
| 60 линий, декабрьская app-сборка, удачное окно | 64,7 Мбит/с | 68,9 Мбит/с |

Ноябрьские CLI-замеры в целом давали более высокую загрузку, чем декабрьские
замеры через приложение на том же домашнем Wi-Fi; путь клиента один и тот же,
разница следовала за сетевым маршрутом и временем суток.

Полная таблица с контекстом — в [docs/benchmarks.md](docs/benchmarks.md).

## Чем я занимаюсь сейчас

Прямо сейчас я делаю клиент для **Windows 11** и **Android**.

## Помощь? (iOS)

Хочется сделать и клиент для iOS, но Apple требует платный аккаунт
разработчика (или аккаунт организации) для распространения VPN-приложений.
Если вы знаете корректный способ оформить это официально — или вы состоите в
организации, которая могла бы помочь — такая информация была бы бесценна.
Пишите: **blagoevski.dimitar25@gmail.com**.

## Честные ограничения

- Один клиент на развёртывание сервера, и серверу нужен оператор.
- Туннель только IPv4. IPv6 и DNS пока не идут через него, kill switch нет
  (на время подключения отключайте IPv6).
- Ретранслятор видит факт связи и размеры пакетов — но не содержимое.
- VK лимитирует и режет скорость своих ретрансляций. Серия переподключений
  может упереться во flood control (подождите немного и повторите), а каждая
  линия скорости-лимитирована — итоговая скорость растёт с числом линий.
- Аудита безопасности не было. Криптография WireGuard не тронута, но формального
  обзора я не проводил.

Подробнее — в [docs/benchmarks.md](docs/benchmarks.md).

## Огромная благодарность этим проектам — они очень помогли

- **[CSQTT](https://github.com/amurcanov/csqtt)** — их архитектура сильно
  помогла спланировать мою, и многие стены, в которые я упирался, я преодолел
  с их помощью.
- **[vk-turn-proxy](https://github.com/cacggghp/vk-turn-proxy)** от cacggghp —
  DTLS-туннель через ретрансляции, из которого выросла вся эта семья.
- **[vk-turn-proxy-macos](https://github.com/genkauzen/vk-turn-proxy-macos)** —
  их клиент ответил на многие мои вопросы «как это чинить».
- **[vk-turn-proxy-ios](https://github.com/anton48/vk-turn-proxy-ios)** —
  то же самое: их документация и обработка воркеров сэкономили мне часы.

Ну и конечно **[WireGuard](https://www.wireguard.com/)** — настоящий VPN.
WGTW существует, чтобы переносить его пакеты.

## Лицензия

[MIT](LICENSE). Сторонние проекты сохраняют свои лицензии.
