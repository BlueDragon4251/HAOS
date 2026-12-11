# HAOS Mobile – physisches Eigentümer-Pairing (Entwicklung)

HAOS verwendet **einen separaten TLS-1.3-Server mit verpflichtendem Client-
Zertifikat**, nicht die ungeschützte Hermes-API. Standardmäßig ist der
Beobachtungsserver ausgeschaltet. Das Netzwerk muss bereits erreichbar sein.

## Einmalige Einrichtung am vertrauenswürdigen HAOS-PC

Als angemeldeter Eigentümer mit eigener Passwortbestätigung:

```sh
sudo /usr/bin/haos-owner remote bootstrap \
  --hostname 192.168.1.44 --bind 192.168.1.44 \
  --device-id mein-handy \
  --mission 00000000-0000-4000-8000-000000000001 \
  --hours 12 --share-content --share-screenshots
```

Die Mission-ID muss eine **tatsächlich vom Eigentümer freizugebende,
vorhandene Mission** sein; die angezeigte UUID ist lediglich ein
**Beispiel**. IP/Hostname müssen zur HAOS-LAN-Adresse und zum
Serverzertifikat passen. Für die PKCS#12-Datei wird zweimal am lokalen
Eigentümer-Terminal ein **mindestens 16 Zeichen langes Passwort** abgefragt;
es gelangt weder in die Shell-Argumente noch in Umgebungsvariablen oder Logs.

Der Befehl erzeugt eine lokale CA und zwei P-256-Zertifikate mit
serverAuth/clientAuth, prüft sie mit OpenSSL, speichert den CA-
Signierschlüssel und den TLS-Server-Key ausschließlich in
`/etc/haos/remote-private` (root-only). **Nur** das per Passwort
verschlüsselte Client-PKCS#12 `/var/lib/haos-owner/remote-export/mein-handy.p12`
und die öffentliche CA-Datei `mein-handy-ca.pem` müssen persönlich und
vertrauenswürdig auf das Smartphone kopiert werden. Keine automatische
Internetfreigabe, QR-PKI-Übertragung, UPnP oder fremde Relay-Dienste.

Nach Import der Dateien über **Geräte** in HAOS Mobile und Eingabe des
PKCS#12-Passworts kann die Verbindung eingerichtet werden.
Der Server muss dafür vom Eigentümer **explizit gestartet** werden:

```sh
sudo /usr/bin/haos-owner remote start
sudo /usr/bin/haos-owner remote status
```

Ein gerätegebundenes Recht gilt höchstens 24 Stunden, immer nur für
explizite Missions-UUIDs. `--share-screenshots` ermöglicht **nur**
Missions-Anwendungs-Captures, keinen vollständigen Desktop und keine Eingaben.
Ohne das Flag zeigt der Client keine Screenshots. Jede Aufnahme blendet die
App spätestens 15 Sekunden nach Aufnahme aus, auch bei einer stockenden
Verbindung. Ein erneuter Abruf derselben Aufnahme verlängert ihre Anzeige nicht.

Widerruf, sofort auch für bereits verbundene Geräte:

```sh
sudo /usr/bin/haos-owner remote revoke mein-handy
sudo /usr/bin/haos-owner remote stop
```

Die private `.p12`-Stagingdatei nach erfolgreichem sicheren Import
vom PC löschen. Nicht in Nextcloud, unverschlüsselten Chats oder
Backups ablegen. Der Server ist mTLS-geschützt, aber direkte Freigabe im
Internet bleibt ein separates Netzwerk-/Firewall-Projekt. Bei Drei-CGNAT
kann die App den Server ohne öffentliche Erreichbarkeit nicht von
außerhalb erreichen; ein ausgeschalteter PC kann selbst keine Verbindungen
annehmen. Das hier ist eine lokale PKI-Provisionierung und ersetzt
**weder** den echten HP-Hardwaretest **noch** einen zukünftigen
Ende-zu-Ende-WAN-Fernsteuerungs-/Fernstartmechanismus.

Für einen Anschluss mit wechselnder öffentlicher IPv4 gibt es einen getrennten
[Dynamic-DNS-Schritt](DYNAMIC-DNS.md). Das schaltet keine Fernsteuerung frei.

## Grenzen

- Zertifikate werden erstmalig erstellt; bestehende PKI wird nicht
  unbemerkt überschrieben oder rotiert.
- Zum Erneuern eines abgelaufenen Gerätegrants ist bisher der
  vom Eigentümer verwaltete manuelle `remote pair`-Weg nötig.
- Zertifikatsschlüssel bleiben auf dem eigenen PC; ohne dessen Zugriff
  oder ein sicher übertragenes Paket kann das Handy sich nicht anmelden.
- Das Serverzertifikat ist standardmäßig 90 Tage gültig.

## Vorhandenen Grant gezielt erneuern

Die lokale Identität der App bleibt gleich; der Eigentümer darf eine
bestehende Freigabe **ohne weitere Berechtigungen** für maximal 24 Stunden
verlängern. Das erstellt keine neuen Schlüssel und wirkt nicht über das
Ablaufdatum des X.509-Zertifikats hinaus:

```sh
sudo /usr/bin/haos-owner remote renew mein-handy --hours 12
```

Der Vorgang wird im root-eigenen Audit protokolliert. Die konkrete
Missionsliste und Screenshot-Freigabe bleiben unverändert.

## Betrieb an wechselnden Standorten

HAOS nutzt weiterhin die vor Ort verfügbare Netzwerkkonfiguration. Optional
kann ein Eigentümer in einer root-eigenen Datei `/etc/haos/sites.json`
nicht überlappende lokale IPv4-Subnetze benennen, zum Beispiel:

```json
{"version":1,"sites":{"hauptstandort":"10.11.20.0/24","zweiter-standort":"10.11.21.0/24"}}
```

`sudo haos-owner site-status` liest den aktuellen Standort-Hinweis aus
den aktiven physischen Schnittstellen. Kein Treffer oder mehrere private
Netze wählen keinen Standort. VPNs werden nicht als physische Schnittstellen
gewertet. Dieser Hinweis schaltet niemals DNS, Routen, Dienste, Firewall
oder Zugriffsrechte um und kann gleiche Netzadressen an unterschiedlichen
Orten nicht auseinanderhalten.

Für privaten Fernzugriff kann ein autorisierter Tailscale-Subnetzrouter
die passende Standort-Route bereitstellen. Dafür sind weder öffentliche
Portweiterleitungen noch Dynu notwendig. Das ersetzt keine TLS-Identität,
Gerätefreigabe oder passende Server-Bind-Adresse.

Für direktes Wake-on-LAN berechnet die Android-App die Broadcast-Adresse
aus der aktiven privaten IPv4-Adresse und Präfixlänge im WLAN/Ethernet.
Sie sendet nicht über Mobilfunk oder ein als aktiv gemeldetes VPN. Für
Fernstart muss ein erreichbarer, autorisierter Sender im Ziel-LAN (zum
Beispiel der Router) das Magic Packet lokal senden; eine solche
Router-Schnittstelle ist hier noch nicht eingebaut. Ein gesendetes Paket
bestätigt nicht, dass die Hardware gestartet ist.

## Testgrenze für Live-Steuerung

Der installierte Offline-Test protokolliert nach der Desktop-Bereitschaft
`HAOS desktop capability preflight`: nativer/nested niri oder Cage,
Desktop-Kennung, bekannte D-Bus-Dienste und angekündigte Portal-Fähigkeiten.
Die Abfrage läuft ohne neue Freigabe und startet weder Aufnahme noch Eingaben.
Ein laufender GNOME-Portalprozess beweist nicht, dass er für die konkrete
Schnittstelle ausgewählt ist. Fehlende Fähigkeiten in einem nested
Software-Gast müssen mit einer nativen Sitzung verglichen werden.
Nur im markierten Wegwerf-Gast vergleicht der Test bei einem gemessenen
Abhängigkeitsfehler und inaktivem `graphical-session.target` einen zweiten
Portalstart, nachdem ein kurzlebiger Benutzerdienst das Ziel eingebunden hat.
Er erfasst den Start-Job, den tatsächlichen D-Bus-Besitz und den Zustand nach
Aufräumen separat. Er startet keine Freigabesitzung und ändert weder den
Produktivstart noch den Desktop oder dessen Portal-Auswahl.

Erst für einen echten Nachweis muss ein separat freigegebener Client in
derselben Sitzung einen sich ändernden Bildschirmstream sehen und einen
Mausklick und eine Tastatureingabe über die authentifizierte Verbindung
auslösen. Die Eingaben müssen in einer sichtbaren Testanwendung nachweisbar
sein. Nach dem Widerruf dürfen weder Eingaben noch Stream weiterlaufen.
Der bestehende Viewer-Test überträgt zwei geänderte Anwendungsbilder über
TLS, während seine Eingaben lokal erfolgen; das ist kein Nachweis für
Fernsteuerung.
