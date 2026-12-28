# xmip-core-transport-ibm-mq

IBM MQ transport: the client protocol a connection to a queue manager speaks over the Transmission Control Protocol (TCP), port 1414 by custom — `MQCONN`, `MQOPEN`, `MQPUT`, `MQGET`, `MQCMIT`, `MQBACK`, `MQCLOSE` and `MQDISC` on the MQ wire. One message on a queue is one Stream. A Receive Location gets from its queue under syncpoint; a Send Location puts on one. Both connect as clients to the queue manager's listener its address names; the queue manager this crate carries (`manager.rs`) is the far end of its tests and the System Tests. A technology of [xmip-core-transport](https://github.com/xmip-io/xmip-core-transport).

A Receive Location gets, and a Send Location puts, on a connection made once per server and queue manager and kept (`transport::Pool`), each queue opened once on it and its handle kept (`Client::held`); one the queue manager closed is replaced. A Stream over the queue manager's `MAXMSGL`, four mebibytes unless its initial data says otherwise, is refused before a byte is written. An arrival's origin is the server, queue manager and queue with the message id, `ibm-mq://host:1414/QM1/ORDERS?msgid=414d5120...`, and it carries the message descriptor's user identifier where there is one, which the identity gates read.

A receive gets one message under syncpoint and waits on an empty queue: `MQGMO_WAIT` with the `wait` setting as the wait interval (one second unless the Location says otherwise; zero answers at once), so a message put meanwhile is got at once and adds nothing to its latency, and `2033` after the interval is an empty receive — an idle Location never spins, and a stopping one is heard within the interval. The reply is read for the interval beyond the connection's `timeout`. The in-process queue manager waits the same way, and a test puts while a get waits through `Session::putting`.

A Send Location puts on the queue its `queue` setting names, on the queue manager its `queue_manager` setting names (ADR-0064, amendment 2026-11-10): the address is the queue manager's listener, host and port, so every send from the Location names the empty target (`Configured::own_target` is `transport::destination::OWN`), which `resolve` reads as the configured queue through `transport::destination::named`. A target naming another queue, queue manager or server still wins: `ibm-mq://host:1414/<queue manager>/<queue>`, `host:1414/<queue manager>/<queue>`, `<queue manager>/<queue>` or `<queue>`, read by `net::Target` in [xmip-core-library-net](https://github.com/xmip-io/xmip-core-library-net).

## Acknowledgement

A receive gets one message under syncpoint, on a connection of its own (no put ever takes it), and that message is its own unit of work: MQ settles a connection's unit whole, so one message a unit is what lets each verdict settle its own message and nothing else. Nothing leaves the queue until the runtime's verdict after the whole receive cycle (`unit::held`): Accepted commits it (`MQCMIT`); Refused puts it on the queue the Location's `backout_queue` names, under the descriptor it came with, and commits the two together (`Client::set_aside`) — MQ has no rejection of a message, and a backout requeue queue (`BOQNAME`) is a convention an application keeps by putting a message there itself; name the queue's own there. A backout queue that refuses the message leaves it where it was, never lost, and stops the Location with MQ's reason where asking again will not mend it. A Location naming none takes a refused message off its queue, not got again, the runtime having audited the refusal and kept the Stream (ADR-0013); Failed backs it out (`MQBACK`), which puts that message, and only it, back on the queue to be got again (at least once, never a loss). No accepted message is ever backed out beside a failed one. A unit an earlier receive left without its verdict is backed out before the next get, and one whose connection broke is backed out by the queue manager. The settling is one call and its reply per message: about a quarter of a millisecond on loopback, held under a millisecond each by `a_thousand_messages_each_its_own_unit_commit_under_a_millisecond_each` in the module's timing program, `tests/measured`. The in-process queue manager models it: a get under syncpoint is held in the conversation's unit, `MQCMIT` and `MQDISC` let it go, `MQBACK` and a broken connection put it back (`Event::Committed`, `Event::BackedOut`).

A message got under syncpoint is the queue manager's own claim: no other getter sees it until it is committed or backed out, so `Transport::claims` answers `None`.

A node that dies after its Ledger has the Message and before its unit is committed is delivered it again, so a receive is at least once: the `MsgId` can be what the putting application chose, so it is no record of what was received (`Arrived::with_record`). Until 2026-12-25 it was, and a second message under an id already seen was taken off the queue and lost.

## Security

Security as IBM MQ defines it, Transport Layer Security (TLS) and a user identification record (ADR-0033 and ADR-0019 clause 3, amendments 2026-12-03). The service links the crate with its `tls` feature.

- **TLS from the first byte.** A Location whose server-connection channel names a CipherSpec (`SSLCIPH`) names the same in `cipher_spec`, and its connections speak Xmip's TLS ([xmip-core-library-tls](https://github.com/xmip-io/xmip-core-library-tls)) before the first segment, as IBM MQ does; without `cipher_spec` the channel is in the clear. The CipherSpec is read as IBM MQ names it (`cipher_spec.rs`): the TLS 1.3 ones, the TLS 1.2 ones of an ephemeral key exchange and authenticated encryption (AEAD), and the aliases `ANY`, `ANY_TLS12`, `ANY_TLS12_OR_HIGHER`, `ANY_TLS13` and `ANY_TLS13_OR_HIGHER`. Xmip's TLS offers the suites it means alone (`tls::ClientSettings::offering`), so the CipherSpec named is the one agreed. One that is weak is refused as the Location is built, saying why and what to name instead: RSA key transport (no forward secrecy; IBM MQ disables it by default from 9.4.1), cipher block chaining (CBC), an eight-byte tag, null, RC4, RC2, DES, 3DES, an export grade, SSL 3.0 and TLS 1.0. So is AES in CCM, which Xmip's TLS does not speak, and a name IBM MQ does not give. The queue manager's certificate is checked against the operating system's trust store for `tls_name`, or the address's host.
- **The channel's name indicated.** The connection indicates the channel's name in its hello (Server Name Indication, SNI) as IBM MQ writes it, `to2e-qmgr1.chl.mq.ibm.com` for `TO.QMGR1`, so a queue manager that presents a certificate per channel (`CERTLABL`) presents the channel's own. Meanwhile the certificate is still checked for the host (`tls::ClientSettings::indicating`). A channel whose name would end its label in a hyphen (one ending in a lowercase letter or a symbol) is refused in words. `outbound_sni = "host_name"` indicates the host instead, IBM MQ's `OutboundSNI=HOSTNAME`.
- **The identity presented** is the one the runtime resolved, in the frames `Configured::FRAMES` declares, a TLS client certificate and a login, each secret read as the connection is made and kept no longer (`protection.rs`):
  - A certificate (a Party's `mutual-tls` identity, or Xmip's own where nothing names one) is presented when the queue manager asks in the handshake (`tls::ClientSettings::presenting`), by the `mutual-tls` module's presenter, which the service links wherever it links ibm-mq (ADR-0019, amendment 2026-12-05).
  - A password (a Party's `password` identity, or the Location's own secret, `Configured::OWN`, for its `user`) goes in the user identification record (`MQCSP`, `security_parameters.rs`), sent before `MQCONN` as IBM MQ's client does. A Party's password goes out only where its presenter is linked, which the service does wherever it links ibm-mq (ADR-0019, amendment 2026-12-05).
  - Only inside TLS: a Location presenting a password or a Party's certificate on a channel in the clear is refused as its node starts, and Xmip's own certificate goes out only where the channel speaks TLS.
- **A refusal said in words.** A queue manager that hangs up on a client in the clear is said to guard its channel by a CipherSpec. One that ends a client's TLS is said to name another CipherSpec or none, or to refuse the certificate presented or demand one where none was. `2035` at `MQCONN` names the user refused, or says that none was presented.
- **The queue manager here** demands what its `Admission` is handed, and links no authenticator (ADR-0019, amendment 2026-11-01):
  - the TLS a node's receives speak (`transport::Guard`), verifying a client's chain and writing what it proved under the names the identity gates read;
  - the check a login is asked of (`net::login::Check`), which refuses a login it does not admit, or none where one is demanded, with `2035`.

  `Session::admitted` says who the client proved to be and the name it indicated. The tests drive both directions with certificates of `tls::fixture::signed`: each presented identity admitted, and each refused with a wrong secret, a stranger's certificate, none, another CipherSpec, or a channel that speaks otherwise.

Not spoken yet (open problem 278): `SSLPEER`, the queue manager's certificate checked by its distinguished name rather than its host name; Advanced Message Security, which signs and encrypts a message's content in the Cryptographic Message Syntax (CMS) and waits on a CMS engine (open problem 52); and channel exits.

## Persistence

A put says its own persistence in the message descriptor, never the queue's default (`DEFPSIST`): `MQPER_PERSISTENT`, which the queue manager logs before it answers, or `MQPER_NOT_PERSISTENT` where `persistent` is off. A temporary dynamic queue takes no persistent message, so a Location that puts on one turns it off.

## The deduplication key

A keyed send (the key `Transport::send_from` is handed, `Outgoing::key`) carries the Journey's identifier as the message descriptor's `MsgId` (`descriptor::message_id_of`): a UUID's sixteen octets then eight zeros, any other key's UTF-8 octets cut or zero-padded to twenty-four, the same on every attempt on one Journey. The put asks no `MQPMO_NEW_MSG_ID`, so the queue manager keeps it as put; a queue manager does not drop a repeated put by it, and a consumer recognizes the repeat by its `MsgId` — Jakarta Messaging (JMS) reads it as `JMSMessageID`, `ID:` and its hex. An unkeyed `send` puts `MQMI_NONE` and the queue manager assigns one, as the in-process `QueueManager` does too.

## The declaration

`src/declaration.rs` declares the settings and the schemes `ibm-mq` and `mq`, which `Configured` reads (`src/configured.rs`); the crate builds with its `declaration` feature alone, as the capability's guide says: [The declaration](https://github.com/xmip-io/xmip-core-transport/blob/main/doc/adding-a-transport.md#the-declaration).

| setting | side | default | what it sets |
| --- | --- | --- | --- |
| `queue_manager` | both | required | the queue manager connected to, unless a target names another |
| `queue` | both | required | the queue got from or put on |
| `channel` | both | `SYSTEM.DEF.SVRCONN` | the server-connection channel connected on |
| `persistent` | send | on | each message put is logged and survives the queue manager's restart |
| `timeout` | both | optional | the wait on a stalled queue manager; unbounded if absent |
| `wait` | receive | 1 s | how long a get waits on an empty queue; zero answers at once |
| `cipher_spec` | both | optional | the channel's CipherSpec; TLS from the first byte, clear if absent |
| `tls_name` | both | optional | the name the queue manager's certificate is checked for |
| `outbound_sni` | both | `channel` | which name TLS indicates: `channel` or `host_name` |
| `user` | both | optional | the user the `MQCSP` record presents |

The channel and the wait a Location takes unless told otherwise, `DEFAULT_CHANNEL` and `DEFAULT_WAIT`, are declared there too, and the code takes them from there; `tls_name` is the capability's `transport::TLS_NAME`.

## Verification

The included workflow is manual-only and calls the versioned shared workflow at
`xmip-io/.github@v1`.
