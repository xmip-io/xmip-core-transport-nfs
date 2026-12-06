# xmip-core-transport-nfs

NFS (Network File System) transport: one file on an export is one Stream,
its name kept beside it, `nfs://server/export/name`. It speaks NFS version 3
over ONC RPC (Open Network Computing Remote Procedure Call) on TCP
(Transmission Control Protocol), RFC 1813 and RFC 5531: the mount program
for the export's root handle, then `CREATE`, `WRITE`, `COMMIT` and `RENAME`
to put a file there, and `READDIR`, `LOOKUP`, `READ` and `REMOVE` to take
one. A Receive Location lists the export and takes each file; a Send
Location writes each Message as a file of the export. A technology of
[xmip-core-transport](https://github.com/xmip-io/xmip-core-transport).

`Session` is the far end the tests and the System Tests stand up, one
client's worth of server over one export in memory; no Location serves
clients itself.

## Receiving and sending

A Location keeps one connection per server (`transport::Pool`), each export
mounted on it once; a receive and a send each hold it for one call and its
reply, never across a file. The mount program is asked on the NFS port
itself, where a server answering both on one port has it.

A Receive Location lists the export (`READDIR`) and hands each file back
unread, passing over a file a send is still writing beside its target
(`transport::claim::may_arrive`), and no more files of a listing than the
runtime has room for. Its body looks the file up on its first read and
reads it a `READ` at a time as the runtime asks, never whole in memory,
until the server says it is the end. NFS has no locking of its own, so
`Transport::claims` answers `NoNativeClaim` (ADR-0024 clause 5). An arrival
names no sender: the file's owner and mode travel beside it.

A Send Location's address is the server, and every send names the empty
target (`Configured::own_target`, `transport::destination::OWN`): the export
its `export` setting names. Each Message is written there as one file, a
`WRITE` of at most 64 KiB (`client::CHUNK`) at a time as it is read from the
Ledger (`Sending::Streamed`), named as the file family names a file
(`transport::file_name::Naming::placed`; ADR-0024, amendment 2026-12-02):
the name the Message was received under, `file.name` in its context; else
the Send Location's `name` pattern, `{message}` in it the Message's
identifier; else the identifier alone. A name naming a path rather than a
file of the export (`..`, `sub/order.edi`) is refused in words, and nothing
is written. A file already of the name is replaced. A test or a tool that
sends bytes it holds names the file itself, a name alone or
`nfs://host:2049/export/name`.

A file is put in place whole or not at all, as the file family puts every
sent file (`transport::claim::Claimant::place`; ADR-0024 clause 5, amendment
2026-12-05): created beside its target under
`<name>.xmip-sending.<node location, percent-encoded>~<start>.<count>.<nanoseconds>`,
which no receive takes, written and committed, then renamed over the target
with `RENAME`, which replaces a file lying there, once whole and kept in the
Ledger (`Transport::holds_back`, `Outgoing::kept`), so a Party's poller
never takes it half written (`src/placing.rs`). Xmip's own server hands a
sent file up as it is renamed into place, never as it is committed under
the name it was written as, and gives each file a numbered handle, so a
name of any length has one within the sixty-four bytes RFC 1813 allows
(`src/session/handles.rs`). A send that fails removes what it wrote; one
whose connection broke first leaves it under the mark (open problem 299).

```toml
[[send_locations]]
name = "Billing"
address = "nfs://files.example:2049"
[send_locations.settings]
export = "/srv/billing"          # /srv/billing/order-1001.edi, for order-1001.edi dropped in
name = "order-{message}.edi"     # /srv/billing/order-<identifier>.edi, for one received otherwise
```

## Acknowledgement

A file is consumed only after the runtime's whole receive cycle:

- **Accepted**: it is removed (`REMOVE`) unless
  `delete_after_retrieve = false`.
- **Refused**: it is left where it lies, whatever the setting: a refusal at
  a transport gate keeps nothing in Xmip, so the file is the only copy. This
  Location does not receive it again while it is unchanged, by the size and
  modification time a `LOOKUP`'s attributes carry, asked only of a refused
  name a listing still shows, since `READDIR` gives names alone; written
  again, it is a new arrival. A server that answers a `LOOKUP` without
  attributes has a refused file received, and refused, on every receive,
  never lost. What is remembered as refused is the node process's: a node
  started again receives a refused file once more.
- **Failed**: it is left, and the next receive lists it again.

## Security

- **The wire.** In the clear both ways: ONC RPC over plain TCP.
- **What it presents.** `AUTH_UNIX` alone: a machine name, a user id and a
  group id the Location's `machine`, `uid` and `gid` settings name, root's
  where left out, with no secret, which the server takes on trust. A
  Location naming a secret is refused as its node starts.
- **Not spoken yet.** RPCSEC_GSS, with Kerberos, for the server to prove
  who Xmip is and to sign or seal each call (open problem 278).

## The declaration

`src/declaration.rs` declares the settings below and the scheme `nfs`, which
`Configured` reads, with `delete_after_retrieve`'s default,
`DELETE_AFTER_RETRIEVE`, and the kind an `AUTH_UNIX` id is; the crate builds
with its `declaration` feature alone, as the capability's guide says:
[The declaration](https://github.com/xmip-io/xmip-core-transport/blob/main/doc/adding-a-transport.md#the-declaration).

| setting | side | default | what it sets |
| --- | --- | --- | --- |
| `export` | both | required | the export listed, and written to where a target names none |
| `delete_after_retrieve` | receive | `true` | removes a file once its receive cycle accepted it |
| `name` | send | optional | the file family's name pattern, `{message}` the identifier |
| `machine` | both | Xmip's own | the machine name `AUTH_UNIX` presents |
| `uid` | both | root | the user id `AUTH_UNIX` presents |
| `gid` | both | root's | the group id `AUTH_UNIX` presents |
| `timeout` | both | unbounded | how long a server stopping mid-reply is waited on |

## Not built yet

- The portmapper, so a server whose mount daemon is on another port than
  NFS's is not reached.

## Verification

The included workflow is manual-only and calls the versioned shared workflow at
`xmip-io/.github@v1`.
