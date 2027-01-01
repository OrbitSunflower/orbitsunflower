# OrbitSunflower

**Il DNS che continua a funzionare quando la Terra non risponde.**

OrbitSunflower è un resolver DNS per reti che restano isolate per settimane: la
Luna, Marte, satelliti, o siti remoti sulla Terra. Da terra si raccolgono i
record, le chiavi e le firme fino alla radice, si firmano due volte (Ed25519 e
ML-DSA-65) e si inviano come un unico pacchetto. Il nodo verifica tutta la
catena DNSSEC una volta sola, al caricamento, e risponde senza alcun server a
monte. Non è una radice alternativa: porta con sé una copia firmata del DNS che
già esiste.

> **Stato: prototipo.** Non è mai stato nello spazio, non ha mai servito
> traffico di produzione e non ha avuto una revisione di sicurezza esterna.

```mermaid
flowchart LR
  auth["Server DNS autorevoli"] -->|"record + DNSSEC"| ground["Stazione di terra<br/>raccoglie e firma (×2)"]
  ground -->|"pacchetto firmato<br/>(un verso, ripetuto)"| node["Nodo isolato<br/>verifica una volta, poi serve"]
  client["Client DNS"] -->|"domanda"| node
  node -->|"risposta + stato (EDE)"| client
```

## Il problema

Le firme DNSSEC della zona radice di Internet durano 13 giorni
([IANA](https://www.iana.org/news/2016/increased-root-zone-and-arpa-signature-validity-periods)).
Quando Marte passa dietro al Sole, la NASA smette di inviare comandi; la pausa
cambia ogni volta — due settimane nel 2023
([NASA](https://www.nasa.gov/solar-system/planets/mars/nasas-mars-fleet-will-still-conduct-science-while-lying-low/)),
24 giorni previsti per il rover Curiosity tra dicembre 2025 e gennaio 2026
([NASA](https://science.nasa.gov/blog/curiosity-blog-sols-4750-4762-see-you-on-the-other-side-of-the-sun)).
Un resolver che accetta solo firme valide si spegnerebbe prima della fine della
pausa, anche con dati ricevuti all'ultimo minuto. OrbitSunflower carica i dati
in anticipo e aggiunge una modalità per continuare oltre la scadenza delle
firme, dichiarandolo in ogni risposta.

## Come funziona

1. **Pacchetto.** Da terra si raccolgono record, chiavi e firme fino alla radice
   in un unico file compresso, firmato due volte: Ed25519 e ML-DSA-65
   (post-quantum). Devono essere valide entrambe prima di interpretare qualsiasi
   altro dato.
2. **Consegna.** Il file viaggia a pezzi numerati e ripetuti. Ogni pezzo è
   firmato da terra con Ed25519 con un contesto proprio, così un pezzo inventato
   viene scartato prima di poter disturbare la ricostruzione; il nodo tiene fino
   a quattro file parziali e non deve mai rispondere.
3. **Controllo.** Il nodo verifica tutta la catena DNSSEC una volta sola, al
   caricamento, contro i trust anchor. Un solo record alterato fa rifiutare
   l'intero pacchetto.
4. **Risposte.** Il nodo dice sempre lo stato dei dati con i codici di errore
   estesi del DNS ([RFC 8914](https://www.rfc-editor.org/rfc/rfc8914)): 3 dati
   vecchi, 5 nome senza DNSSEC (dichiarato da terra), 7 firma scaduta, 22 nome
   non a bordo, 0 memoria persa. Un nome che non porta non viene mai dichiarato
   inesistente.
5. **Ricevuta.** Una prova scrive una ricevuta firmata; a terra si ricalcolano
   tutte le risposte e si confrontano.

`serve` ricorda l'ultima consegna e l'ultima ora vista: una consegna più vecchia
viene rifiutata e un orologio che torna indietro non fa rivivere firme scadute.
Lo stato è tenuto in due copie con controllo di integrità e l'ultimo pacchetto
accettato è salvato a parte: se una copia o il pacchetto principale si rovina,
il nodo riparte dall'altro invece di fermarsi.

## Installazione

```sh
go install github.com/OrbitSunflower/orbitsunflower/cmd/orbitsunflower@v0.1.1
```

I binari rilasciati hanno un file `SHA256SUMS` e un'attestazione di provenienza.
Per controllare un file scaricato:

```sh
sha256sum -c SHA256SUMS   # oppure: shasum -a 256 -c SHA256SUMS
gh attestation verify orbitsunflower-<os>-<arch> --repo OrbitSunflower/orbitsunflower
```

I binari per macOS non sono firmati con un certificato Apple Developer, quindi
Gatekeeper li segnala.

## Prova

Serve Go 1.27.5 o successivo. Le dipendenze si scaricano dal proxy dei moduli Go
e sono fissate da `go.sum`.

```sh
./demo.sh
```

Simula 20 giorni senza contatti e confronta tre modalità:

| Modalità | Cosa fa quando i dati invecchiano |
|---|---|
| `ttl` | butta i record alla scadenza del TTL, come una cache semplice |
| `strict` | serve dati vecchi finché le firme DNSSEC sono valide, poi si ferma |
| `hold` | continua anche dopo, fino alla data autorizzata da terra |

Per interrogarlo a mano, con l'orologio avanti di 14 giorni. La modalità
predefinita è `strict`, che a 14 giorni rifiuta le firme scadute; `hold` va
chiesta esplicitamente (e si può restringere a certi nomi con `-hold-names`):

```sh
cd demo
../orbitsunflower serve -anchor lab/anchor.ds -ahead 14 -mode hold
```

Poi, in un altro terminale:

```sh
dig @127.0.0.1 -p 5353 rover.mars.internal AAAA
```

Con nomi veri di Internet (il comando interroga 1.1.1.1; cambialo con
`-resolver`):

```sh
../orbitsunflower pack -names ietf.org,nasa.gov -out real.orbit
../orbitsunflower serve -bundle real.orbit -state real.state -mode hold
```

## Stato delle risposte

- I dati con firme ancora valide escono come **autenticati** (flag AD).
- I dati **vecchi** (oltre il TTL, firme valide) escono con EDE 3; una risposta
  negativa vecchia usa EDE 19.
- In `hold`, i dati **oltre la scadenza della firma** escono senza AD, con EDE 3
  ed EDE 7 e la data limite, fino a `HoldUntil`; dopo è SERVFAIL con EDE 7. Un
  client che verifica DNSSEC per conto suo li rifiuta comunque.
- TLSA, SMIMEA, SSHFP, OPENPGPKEY e CERT non sono **mai** serviti con firma
  scaduta in `hold` (SERVFAIL, EDE 7).
- Il bit CD non toglie un rifiuto. L'RFC 4035
  ([§3.2.2](https://www.rfc-editor.org/rfc/rfc4035#section-3.2.2)) dice che in
  quel caso un server dovrebbe (SHOULD) restituire i dati, ma alcuni forwarder
  impostano CD senza validare, e passerebbero dati scaduti senza avviso.
- Un nome **non a bordo** è SERVFAIL con EDE 22, mai NXDOMAIN.
- Un nome che la terra dichiara **senza DNSSEC** esce senza AD e con EDE 5;
  `pack` rifiuta di portarlo finché non ha provato, con un NSEC o NSEC3 firmato,
  che la delega è davvero senza DS.

Vedi [docs/](docs/) per architettura, modello delle minacce, formato del
pacchetto, operazioni e l'elenco completo dei limiti.

## Orologi

L'ora del nodo parte dal più recente tra l'ora salvata e la data di creazione
del pacchetto, avanza con il clock monotòno e non torna mai indietro. Segue
l'ora di sistema in avanti solo entro un limite (`-maxjump`, 365 giorni di
partenza) e adotta un salto grande nell'ora salvata solo dopo che ha retto per
dieci minuti.

Un pacchetto accettato con una data di creazione nel futuro porta avanti anche
l'ora salvata (il nodo si fida della data firmata da terra). **L'ora di terra va
quindi controllata prima di firmare**, altrimenti il nodo si crederà più avanti
di quanto sia.

## Limiti

- `pack` interroga un resolver ricorsivo in chiaro; DNS su TLS o HTTPS non è
  implementato.
- La build ARM è prodotta da `satellite/package.sh`; non è stata provata su
  hardware reale.
- Il collegamento è simulato: i pezzi non viaggiano ancora su radio o QUIC.
- I wildcard non vengono espansi: una domanda che combacerebbe con un wildcard è
  SERVFAIL con EDE 22, mai sintetizzata e mai NXDOMAIN. Anche un nome sotto un
  DNAME è SERVFAIL con EDE 22, e `pack` rifiuta di prenderlo. Per un nome coperto
  da una zona completa, le risposte negative portano gli NSEC del pacchetto
  (solo NSEC, non NSEC3) e sono autenticate.
- Un record senza firma è rifiutato, salvo i nomi elencati con `pack -unsigned`,
  che la terra prova insicuri prima di impacchettare; il nodo non rifà quella
  prova e si fida della firma sul pacchetto.
- Senza memoria (entrambe le copie di stato perse o rovinate) e con l'ora di
  sistema rimasta indietro, il nodo crede le firme ancora valide e serve dati
  già scaduti come validi (AD attivo, nessun errore esteso) in ogni modalità;
  l'errore di memoria persa (EDE 0, senza AD) compare solo quando può vedere che
  il pacchetto è scaduto, e solo in `hold`.
- La chiave di terra è una sola e non si può ruotare: se si perde il nodo non si
  aggiorna più, se viene rubata si possono firmare pacchetti falsi finché il
  furto non si scopre. La rotazione è prevista in una versione successiva.
- La ricevuta prova che le risposte sono corrette e vengono dalla chiave del
  nodo; da sola non prova che il nodo fosse in orbita.
- Un forwarder davanti al nodo può nascondere lo stato dei dati. Senza
  validazione DNSSEC di solito perde gli Extended DNS Errors, e se è impostato
  per servire dati vecchi può continuare a rispondere oltre la data limite. Vedi
  [operazioni](docs/operations.md#forwarders).
- `serve` non limita le richieste e non va esposto su Internet.
- Linux e macOS sono i sistemi provati in CI. Gli altri Unix non sono provati e
  alcuni (come Solaris e illumos) non compilano, perché il blocco dei file usa
  `flock`. Windows non è supportato.
- Il codice non ha avuto una revisione di sicurezza esterna.

## Versione per il satellite

```sh
./satellite/package.sh
```

crea un archivio per ARM a 32 bit per OPS-SAT PRETTY dell'ESA: un solo programma
statico, senza rete e senza dipendenze. Il formato segue il
[modello non ufficiale di mruspace](https://github.com/mruspace/opssat-pretty-template)
e va confermato con l'ESA. La prova usa un orologio virtuale che parte dalla
creazione del pacchetto, quindi dà lo stesso risultato qualunque sia il giorno.

## Test

```sh
go vet ./... && go test -race ./...
go test -tags prelaunch ./...
go test ./internal/orbit -run xxx -fuzz FuzzAnswer -fuzztime 60s
```

Dipendenze, fissate in `go.sum`: miekg/dns 1.1.74, fxamacker/cbor 2.10.0, x448/float16 0.8.4 e
golang.org/x. Le licenze sono in [licenses/](licenses/).

Licenza: MIT (vedi [LICENSE](LICENSE)). In inglese: [README.md](README.md).
