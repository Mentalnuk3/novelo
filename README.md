# Novelo

**A ball of yarn. Pull one thread and the next comes with it.**

<img src="novelo.jpg" alt="A ball of dark yarn with a single thread pulled out of it" width="420">

Novelo is an OSINT engine that chains. You give it one lead. It works out which
sources accept that kind of lead, runs them, stores every raw response with a
SHA-256 hash, pulls new leads out of the response, and starts over.

It is not a tool launcher. A launcher runs Sherlock on a username and stops. Here
the email Maigret found goes into Holehe, the handle Holehe found goes back into
Sherlock, the SteamID64 that came out of `ResolveVanityURL` goes into the friends
list, and the map builds itself while you do something else.

You can start it from a phone over a dropping 4G link, close the connection, and
come back later. The worker keeps going.

---

## What is actually different here

Most of the sources are public tools you already know. The engine around them is
the part worth reading.

### 1. Leads carry weight, and weak ones do not spend queries

Every discovered lead is born with a weight from 1 to 100, decided by **how it was
obtained**, not by what it is:

| Weight | Origin |
|---|---|
| 100 | you typed it |
| 90 | a dedicated extractor over an endpoint verified against documentation |
| 85 | derived from format (`user@company.com` gives you `company.com`) |
| 80 | a platform handle promoted to a generic username |
| 45 | regex over the output of a tool that only prints confirmed hits |
| 30 | regex over arbitrary text |

From depth 2 on, only leads at 70 or above generate new queries. The rest are
recorded on the map and stop there.

This is what makes depth 3 possible. Measured on a real case:

```
before          158 seeds,  71 examined,  94 stuck pending, queue dead
after           158 seeds,   5 examined, 153 noted,         queue drained
```

The 150 noted leads were profile URLs from Sherlock, Maigret and WhatsMyName. They
are still in the report, marked `not examined`, with their weight next to them. If
one interests you, open a new case with it and it runs at full weight. The engine
**defers**, it does not discard.

### 2. HTTP 200 with a body saying "nothing here" is not a success

```json
{"response": {"success": 42, "message": "No match"}}
```

That is Steam telling you the vanity URL does not exist. It arrives as HTTP 200
with plenty of text in it, so a naive runner records `ok`, and you close the case
believing the person is not on Steam when in fact the query was wrong.

Novelo declares semantic emptiness per source. A real case had three lines of
false `ok` from Steam before this existed.

### 3. Private is a finding, not an error

`401` on a friends list means the account exists and hid its social graph. That is
information. Reporting it as an error throws it away and makes the tool look
broken.

### 4. The report tells you what it did not do

- Sources skipped for a missing API key are listed by name. A short report is not
  the same as an empty one, and you should never have to guess which.
- Every endpoint carries a `verified` flag. Sources whose endpoint was written from
  memory rather than checked against documentation are called out.
- Every raw response is on disk with its SHA-256 and a UTC timestamp.

---

## Quick start

Debian 13 or Ubuntu 24.04, on a machine you can reach over SSH.

```bash
git clone https://github.com/Mentalnuk3/novelo.git
cd novelo
./install.sh
```

The installer is idempotent. It builds an isolated Python venv, installs the CLI
tools, fetches the Go binaries, and finishes by asking the engine itself, with
`env -i` and no PATH at all, whether it can still find every tool. That last check
matters: the worker runs detached and never reads your shell profile.

Then, from anywhere:

```
ot
```

```
  1  New case
  2  View reports
  3  Cases and progress
  4  Resume a stalled case
  0  Quit
```

---

## API keys and credentials

**Novelo runs without any of them.** 29 of the 35 sources need nothing at all:
every dork pack, Sherlock, Maigret, WhatsMyName, Holehe, Instaloader,
PhoneInfoga, Subfinder, Amass, whois, ExifTool, crt.sh, NHTSA, Mojang, Roblox,
RIPEstat and DNS-over-HTTPS. A source without its key is **skipped**, and the
report names it and says why, so a thin report is never mistaken for an empty
world.

These six are what keys buy you:

| Key | Unlocks | Where | Cost | Without it |
|---|---|---|---|---|
| `STEAM_API_KEY` | `steam_resolve`, `steam_summary`, `steam_friends` | [steamcommunity.com/dev/apikey](https://steamcommunity.com/dev/apikey) | free | no Steam at all, including the only direct social graph in the set |
| `OPENXBL_KEY` | `xbox_profile` | [xbl.io](https://xbl.io/) | free tier | no Xbox gamertag lookup |
| `PLATETOVIN_KEY` | `plate_to_vin` | [platetovin.com](https://platetovin.com/) | **paid, per call** | a US plate cannot start a chain; a VIN still works free through NHTSA |
| GHunt session | `ghunt_email` | see below | free, but costs an account | a `@gmail.com` address gets only Holehe and dorks |

### Getting them

**Steam.** Sign in and request a key. Steam requires the account to have spent
about 5 USD at some point, so a brand new account will be refused. The domain
field on the form is a label, not a verification: it accepts `localhost`.

**Xbox (OpenXBL).** Sign in with a Microsoft account and create a key on the
dashboard. The free tier is generous enough for investigative use.

**PlateToVIN.** The only paid hop in the whole engine, and the only one you can
skip entirely. If you already have a VIN, NHTSA decodes it for free and
`plate_to_vin` never runs.

Store the first three with:

```bash
engine/apikey.sh steam
engine/apikey.sh xbox
engine/apikey.sh plate
engine/apikey.sh status     # shows which are set, never the values
```

That script reads with **echo off**, so the key never enters your shell history
or shows up in `ps`. It then **tests the key against the live API and refuses to
write it if the API says no**. A wrong key on disk is worse than no key: the
source stops being "skipped, missing key" and starts returning HTTP errors that
look like a broken endpoint. The file lands at mode 600.

### GHunt is different, and you should know how

GHunt does not use an API key. It needs **cookies, OSIDs and an Android master
token** from a Google account you are signed into, stored at
`~/.malfrats/ghunt/creds.m`.

That is not a scoped credential. A Steam key grants access to Steam and you
revoke it in one click. This grants broad access to a Google account, sitting in
a file on the box. If the box is compromised, the account goes with it. Google
also bans accounts used this way, so the session expires on its own schedule.

**Use a throwaway account created for this and nothing else.** Then, once:

```bash
venv-ghunt/bin/ghunt login
```

Choose option **2** (paste base64 authentication) and use the GHunt Companion
browser extension to produce the blob. Option 1 puts GHunt in listening mode on
port 60067 of the machine it runs on, which does not work over SSH unless you
forward that port:

```bash
ssh -t -L 60067:127.0.0.1:60067 you@box venv-ghunt/bin/ghunt login
```

When the session dies, the engine does not lie about it. It detects the invalid
session, drops the source for the rest of the case, and writes that in the
report rather than returning "not found" for everyone.

---

## Sources

35 sources across 19 lead types. The registry itself is the reference:
[engine/sources.py](engine/sources.py) carries a note on every entry explaining
why it is shaped the way it is.

| Lead | Sources |
|---|---|
| username | Sherlock, Maigret, WhatsMyName, dork pack |
| email | Holehe, GHunt, dork pack |
| domain | crt.sh, Subfinder, Amass, whois, DNS-over-HTTPS, dork pack |
| IP | RIPEstat prefix overview |
| phone | PhoneInfoga, dork pack |
| Instagram / TikTok | Instaloader, dork pack |
| Roblox | profile, **name history** |
| Steam | vanity resolve, summary, friends |
| Xbox / Minecraft / PSN | OpenXBL, Mojang, unofficial lookup |
| Battle.net | dork pack |
| VIN / plate | NHTSA decode, NHTSA recalls, plate to VIN |
| any URL | ExifTool metadata, dork pack |
| person name / address | dork packs |

Dork packs do not scrape. Search engines block automation, and an engine that
tries gets a captcha and returns garbage. Novelo builds the query and hands you
four ready links (Google, Bing, DuckDuckGo, Yandex) plus pairwise cross-references
between the strongest leads in the case.

The Roblox name history endpoint is the one to know about. It returns previous
usernames uncensored. Someone who changes their handle after being reported stays
linked to what they did before.

---

## What it will not do

- **It does not attack anything.** Everything is open source data or a public API.
  Amass runs in passive mode on purpose.
- **It does not look up a plate owner.** Without a permissible use under the DPPA
  (18 U.S.C. 2721), the vehicle chain stops at make, model and year. The filter is
  an allow-list applied **before** anything is written to disk, so a field nobody
  anticipated never gets through by accident.
- **It touches the target exactly once, and tells you.** Every source reads a third
  party index or a public API, except `exif_meta`, which downloads a document from
  the target's own server to read its metadata. That source is labelled, capped at
  20 MB, deletes the file afterwards, and only accepts document and media
  extensions.
- **It does not confirm identity.** It assembles leads. The same username on twenty
  sites is strong evidence, not proof, and two people can share a handle.

---

## Before you use this

The name history pivot exists because someone who harasses a child in a game
changes their handle after the report and expects that to be the end of it.
That is what this tool is for.

The same chain works in the other direction. The pieces Novelo composes are all
public already, so it does not create a capability that did not exist, but putting
them behind one command does lower the effort. Use it on an investigation you can
justify, keep the raw files and their hashes, and remember that a lead with weight
45 is a lead and not a fact.

---

## How it works

```
seed ──> router picks sources by type AND by value shape
           │
           ├─> CLI    subprocess, no shell, absolute paths resolved by the engine
           ├─> HTTP   key in the header, never in the URL
           └─> DORKS  builds queries, runs nothing
           │
         DPPA filter (before touching disk)
           │
         raw response written with SHA-256
           │
         extractor pulls new leads, weighted by how they were obtained
           │
           └──> back to the top, until max depth or the weight cut
```

Adding a platform means adding one entry to `engine/sources.py`. The runner and the
router are generic and never need to know it exists.

Read `engine/sources.py` first. Every entry carries a note explaining why it is
shaped the way it is, and most of those notes exist because something broke in a
real case.

---

## Layout

```
engine/
  cli.py        menu and commands
  worker.py     detached worker, survives the connection dropping
  store.py      SQLite queue, cases, results, crash recovery
  runner.py     runs sources, DPPA filter, retries, semantic emptiness
  chain.py      extractors, format derivations, lead weights
  sources.py    the source registry. Start here.
  seeds.py      lead types, normalisation, validation
  report.py     HTML and TXT, inline SVG link graph, no external libraries
  wmn.py        WhatsMyName list consumer
  meta.py       ExifTool wrapper (downloads, reads, deletes)
  gh.py         GHunt wrapper
  apikey.sh     key entry with live validation
docs/
  examples/     a sample report, generated from public test accounts
                (builderman is Roblox's official co-founder account, and the
                 VIN is NHTSA's own documentation sample)
```

The report is a single HTML file with an inline SVG graph and no CDN, because it is
usually opened through an SSH tunnel where an external stylesheet would leave you
with a blank page.

---

## Credits and licences

Novelo is MIT licensed. It **invokes** the tools below as separate processes and
does not link against them, so their licences do not extend to this code. Their
authors did the hard part.

| Tool | Licence |
|---|---|
| [Sherlock](https://github.com/sherlock-project/sherlock) | MIT |
| [Maigret](https://github.com/soxoj/maigret) | MIT |
| [WhatsMyName](https://github.com/WebBreacher/WhatsMyName) | list, CC BY 4.0 |
| [Holehe](https://github.com/megadose/holehe) | GPL-3.0 |
| [GHunt](https://github.com/mxrch/GHunt) | AGPL-3.0 |
| [Instaloader](https://github.com/instaloader/instaloader) | MIT |
| [PhoneInfoga](https://github.com/sundowndev/phoneinfoga) | GPL-3.0 |
| [Subfinder](https://github.com/projectdiscovery/subfinder) | MIT |
| [Amass](https://github.com/owasp-amass/amass) | Apache-2.0 |
| [ExifTool](https://exiftool.org/) | Artistic / GPL |

Free public APIs used without a key: crt.sh, NHTSA vPIC, Mojang, Roblox,
RIPEstat, Google DNS-over-HTTPS.
