# Глава 6. Диагностика ошибок

Все ошибки ниже встретились при настройке реальной лаборатории (FreeIPA 4.12.2, РЕД ОС 8, Windows Server 2025).

| Симптом | Причина | Что делать |
|---|---|---|
| `ipa trust-add`: CIFS, код `3221225485` (`0xC000000D`), «An invalid parameter was passed…» | Heimdal-сборка Samba (`…h.red80`) поверх FreeIPA на MIT, плюс баг Samba 4.23 с `kinit` и gssproxy | [Глава 3](03-samba-redos.md): откат на MIT-сборку `…m.red80`, `versionlock` |
| `ipa trust-add`: CIFS, код `3221225581` (`0xC000006D`), «The attempted logon is invalid…» | Неверный логин или пароль администратора AD, либо учётная запись заблокирована | Проверь пароль через `kinit Administrator@AD.EXAMPLE.TEST`, на DC: `Get-ADUser <имя> -Properties LockedOut,BadLogonCount`, при блокировке `Unlock-ADAccount` |
| `ipa dnsforwardzone-add`: для одного имени зоны допустим только один тип зоны | Есть пустая обычная зона с тем же именем | `ipa dnszone-find`, при необходимости `ipa dnszone-del` для пустой зоны |
| `dig` в зону AD даёт `SERVFAIL` | DNSSEC-валидация в `named` | [Глава 1.2](01-prepare.md): `dnssec-validation no;`, перезапуск `named` |
| DC резолвит имя сервера IPA в два адреса | Кэш DNS на DC | `Clear-DnsServerCache -Force` |
| `smbclient`: `Failed to open registry /var/lib/samba/registry.tdb` | Запуск без `sudo` | Это не ошибка доверия. Для диагностики используй `sudo smbclient …` |
| `smbclient -U Administrator`: `NT_STATUS_LOGON_FAILURE` | В русской Windows встроенная учётная запись называется «Администратор» | Используй реальное имя учётной записи |
| `id user@ad` не находит пользователя | Кэш SSSD или не готово доверие | Подожди минуту, `sudo sss_cache -E`, проверь `ipa trust-show` |
| Создание доверия упирается в остаток старого | После `ipa trust-del` не удалено доверие на DC | «Домены и доверие» → «Удалить» или проверь `Get-ADTrust -Filter *` |

## Winbind не запускается после обновления Samba до 4.23

### Условия и симптомы

Раздел относится к уже созданному доверию FreeIPA ↔ AD: DNS и контроллер домена AD доступны, `ipa trust-show` показывает доверие, но служба `winbind` завершается с ошибкой. Не используй эти действия как универсальное исправление для любого сбоя Winbind.

В проверенной лаборатории с `ipa-server-4.12.5-1.red80` и `samba-4.23.12-3m.red80` обнаружились две последовательные ошибки совместимости. После устранения первой проявилась вторая:

```text
add_trusted_domains_dc: Ignoring WITHIN_FOREST trust
Can't find winbindd domain [AD]
```

```text
dsdb_trust_forest_info_to_lsa(AD) - NT_STATUS_INVALID_PARAMETER
```

Здесь и далее `ad.example.test` — DNS-имя домена AD, `AD` — его NetBIOS-имя, `ipa1.ipa.example.test` — сервер FreeIPA. Подставь значения своей лаборатории.

### 1. Сначала исключи обычные причины

Проверь доступность DNS и контроллера домена, состояние доверия и журналы служб:

```bash
ipa trust-show ad.example.test
ipa trustdomain-find ad.example.test
ipa trust-fetch-domains ad.example.test
sudo systemctl status smb winbind --no-pager
sudo journalctl -u smb -u winbind --since "30 min ago" --no-pager
```

Если других ошибок нет, перезапусти службы и подожди около минуты:

```bash
sudo systemctl restart smb
sudo systemctl restart winbind
```

**Не удаляй доверие, TDB-файлы Samba и не меняй секреты как первое решение.** Это может разрушить работающую конфигурацию и не устраняет описанную несовместимость форматов.

### 2. Сделай резервную копию изменяемых атрибутов

Команды ниже выполняй на IPA-сервере в root-сессии после получения билета администратора IPA:

```bash
sudo -i
kinit admin
export TRUST_DN='cn=ad.example.test,cn=ad,cn=trusts,dc=ipa,dc=example,dc=test'
ldapsearch -Y GSSAPI -H ldap://ipa1.ipa.example.test \
  -LLL -o ldif-wrap=no -b "$TRUST_DN" -s base \
  ipaNTTrustAttributes ipaNTTrustForestTrustInfo \
  > /root/trust-topology.before-version-fix.ldif
```

> **Важно:** `ipa trust-show ad.example.test --all --raw` может вывести `ipaNTTrustAuthIncoming` и `ipaNTTrustAuthOutgoing`. Это секретные значения: не вставляй такой вывод в статьи, журналы заявок, скриншоты и GitHub. Для этой диагностики запрашивай только два атрибута, показанные выше.

### 3. Убери ошибочный признак `WITHIN_FOREST`

Если в журнале есть `Ignoring WITHIN_FOREST trust`, а атрибут имеет значение `40`, исправь его штатной командой IPA:

```bash
ipa trust-mod ad.example.test --setattr=ipanttrustattributes=8
```

Значение `8` сохраняет признак доверия леса, но убирает ошибочный `WITHIN_FOREST`. IPA применяет изменение примерно в течение 60 секунд. Подожди, затем перезапусти службы:

```bash
sleep 60
systemctl restart smb
systemctl restart winbind
systemctl status smb winbind --no-pager
```

Если обе службы работают и `wbinfo -t` успешен, переходи сразу к [проверке результата](#5-проверь-результат). Если в журнале осталась ошибка `dsdb_trust_forest_info_to_lsa ... NT_STATUS_INVALID_PARAMETER`, проверь версию Forest Trust Info ниже.

Соответствующее исправление upstream: [FreeIPA, commit f274df651ff8c352527c78f837cdff02e8eaa8f6 — Trust: fix tdo with WITH_FOREST](https://github.com/freeipa/freeipa/commit/f274df651ff8c352527c78f837cdff02e8eaa8f6).

### 4. Исправь версию Forest Trust Info только при подтверждённой ошибке

В проверенном случае бинарное значение `ipaNTTrustForestTrustInfo` начиналось с версии `0` в little-endian, тогда как Samba 4.23 ожидала версию `1`. Следующий скрипт:

1. получает только этот атрибут через LDAP;
2. декодирует Base64;
3. завершается с ошибкой, если текущая версия не равна `0`;
4. меняет **только первые 4 байта**: версию `0` на `1` (uint32, little-endian; байты `01 00 00 00`) и сохраняет остальные байты без изменений.

```bash
python3 - <<'PY' > /root/forest-trust-info-v1.b64
import base64
import os
import struct
import subprocess

raw = subprocess.check_output([
    "ldapsearch", "-Y", "GSSAPI", "-H", "ldap://ipa1.ipa.example.test",
    "-LLL", "-o", "ldif-wrap=no", "-b", os.environ["TRUST_DN"],
    "-s", "base", "ipaNTTrustForestTrustInfo",
], text=True)
line = next(
    (line for line in raw.splitlines()
     if line.startswith("ipaNTTrustForestTrustInfo:: ")),
    None,
)
if line is None:
    raise SystemExit("Бинарный атрибут ipaNTTrustForestTrustInfo не найден")
data = base64.b64decode(line.split(":: ", 1)[1].strip())
if len(data) < 4:
    raise SystemExit("Значение Forest Trust Info слишком короткое")
version = struct.unpack_from("<I", data)[0]
if version != 0:
    raise SystemExit(f"Ожидалась версия 0, получена {version}; ничего не меняем")
fixed = struct.pack("<I", 1) + data[4:]
print(base64.b64encode(fixed).decode("ascii"))
PY
```

Перед изменением убедись, что резервная копия из шага 2 существует. Примени новое значение:

```bash
NEW_FTI="$(tr -d '\n' < /root/forest-trust-info-v1.b64)"
ldapmodify -Y GSSAPI -H ldap://ipa1.ipa.example.test <<EOF
dn: $TRUST_DN
changetype: modify
replace: ipaNTTrustForestTrustInfo
ipaNTTrustForestTrustInfo:: $NEW_FTI

EOF
unset NEW_FTI
rm -f /root/forest-trust-info-v1.b64
```

Не выполняй это изменение, если версия не равна `0`, резервная копия отсутствует или ошибка в журнале другая. Не меняй SID, учётные данные и остальные байты структуры.

Подожди не менее 60 секунд и перезапусти сначала SMB, затем Winbind:

```bash
sleep 60
systemctl restart smb
systemctl restart winbind
```

Соответствующее исправление upstream: [Samba, commit 96c3d2d1ad6c947678a15928de258f462c3ea4ed — dcerpc: make sure forest trust info structure version is 1](https://github.com/samba-team/samba/commit/96c3d2d1ad6c947678a15928de258f462c3ea4ed).

### 5. Проверь результат

```bash
wbinfo -t
wbinfo --online-status
wbinfo --domain-info AD
sssctl domain-status ad.example.test
id Administrator@ad.example.test
ipactl status
systemctl --failed
systemctl is-system-running
```

Ожидаемый результат:

- `wbinfo -t` сообщает об успешной проверке секрета доверия;
- домены в `wbinfo --online-status` имеют состояние `active connection`;
- `wbinfo --domain-info AD` возвращает DNS-имя и SID домена;
- `id` возвращает UID и группы пользователя AD. В русской локализации Windows вместо `Administrator` может потребоваться `Администратор`;
- компоненты `ipactl status` находятся в состоянии `RUNNING`, `systemctl --failed` пуст.

В проверенной сборке `ipa-server-upgrade` завершался успешно, но сам не менял эти два значения. Это наблюдение конкретной лаборатории, а не утверждение о всех выпусках FreeIPA и РЕД ОС.

## Что собирать при обращении за помощью

```bash
rpm -qa | grep -iE "^ipa-|samba|gssproxy|libwbclient" | sort
sudo tail -60 /var/log/httpd/error_log | grep -iE "trust|cifs|samba|NT_STATUS"
sudo tail -40 /var/log/samba/log.winbindd
sudo journalctl -u gssproxy --since "10 min ago" --no-pager | tail -40
ipa trustconfig-show
```

Не публикуй пароли и реальные имена доменов: замени их на вымышленные.
