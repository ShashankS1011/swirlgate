# The brain: online, offline and the first checkup

Is the brain up, how do I switch it on and off, what does "silent" mean, and what does it tell me first? The other pages are listed in [the map of the guide](brain.md#the-pages).

## The heartbeat and "silent"

The agent calls `heartbeat` every 15 seconds (once a minute while the brain is switched offline), with its version and whether its model answers. The
page shows the last one. `swirlgate-brain-watch.timer` looks every minute; with **no heartbeat for
90 seconds** the brain is **silent**:

- one `brain` notification, severity `urgent`: *The brain is silent since HH:MM*, and an audit row
  `brain.silent`;
- when heartbeats come back, one `info` message: *The brain is back* — never one message per minute
  in between.

Silent changes nothing about the firewall's rules for now; it is a signal to look at the brain box
and the cable. With no brain paired the timer does nothing, and a brain you switched offline is never
silent (see [Online and offline](#online-and-offline)).

**When the brain box loses power** (no clean shutdown): the firewall
called the brain silent two to three minutes after its last heartbeat (90 seconds, plus up to the watch's minute), kept
its mode and changed nothing — no action, no set touched.

When the box came back the agent started by itself,
waited for its model to load, and went on: the pairing and the incident book survived, and nothing old was acted on
again. The messages waited in the notification spool while their receiver was down and went out when it was back
(see [Notifications](notifications.md#how-delivery-works): one that waited says *sent late*, and a
*silent* and its *back* that both waited go as one message that says it happened and is over).

A power cut can also
undo a runtime-only route on the brain box: the agent's doctor `routes` fails when the default route that wins
leaves round the firewall.

## Online and offline

A brain box with a GPU is rarely on all day. You turn it on, take a look and the advice, and turn it off
again. Without a word to the firewall every power-off would be an urgent *The brain is silent*. So
the brain has a switch: **online** or **offline**. It is runtime state, like the mode — one click, one
audit row (`brain.online` / `brain.offline`), nothing staged, nothing to apply.

**Offline** the firewall behaves as if there were no brain:

- the pairing stays, but the brain's token answers only `heartbeat` (which says `offline`): `tools/list`
  shows that one tool, and any other call is refused with *the brain is offline* and audited as
  `brain.refused`, at most once a minute;
- the mode goes down to `management` (its own `brain.mode` row, no message) and stays there: the mode
  buttons are disabled, and neither you nor the brain can raise it;
- no *silent* alarm, however long its box is off. If its box is on and still sends heartbeats, the page
  says so (*its box is on*);
- timed actions that are running keep their time: offline does not release them, they end by themselves.

The firewall works fully either way.

**Online** starts the brain like a fresh connection: the state is **Starting…** until the first
heartbeat, then **Online**; the agent does its [first checkup](#the-first-checkup) again and works with the
groups of its mode until it is switched off. If no heartbeat comes within `[brain] start_minutes`
(default 15), the brain is **Silent** and you get one `warn` message, *The brain did not come up*: the box
did not start, or the wake did not reach it. A brain that came up and then went quiet for 90 seconds is
silent with the urgent message, as above.

### The switch

- **Add-ons → Brain**: the state as a badge (Online, Starting…, Silent, Offline) with since when and by
  whom, and one button for an admin, **Switch online** / **Switch offline**. A viewer sees the state.
  An admin may switch at any time, also in defense.
- **The command line**, as root, for a cron job or a home-automation call over SSH:

  ```
  sudo swirlgate brain offline
  sudo swirlgate brain online
  sudo swirlgate brain status
  ```

  `status` prints one line: the state, since when and by whom (a silent brain: since its last heartbeat, and
  no one, since nobody switched it silent), the mode and the last heartbeat. The CLI's
  switches are audited as `cli`.

Switching by hand sends no notification (you know).

### A daily window

`[brain] window = "07:00-08:30"` switches the brain online at the start and offline at the end, every day,
in this box's local time; a window may cross midnight (`"23:30-00:15"`) and is at least 15 minutes long.
Set it in the **Schedule** form on Add-ons → Brain (staged and applied like any setting); the page shows
the next edge. Each edge sends one `info` message (*The brain is online* / *offline*) and is audited with
the actor `swirlgate`.

- Each edge is applied once. A switch by hand inside the window holds until the next edge.
- If the firewall was off across an edge, it applies the side it is on when it comes back, once.
- At the end, a running **defense** is not cut short: the brain goes offline on the first minute after
  defense ended (its clock ran out, or the brain or you lowered the mode).

### Wake-on-LAN

With `[brain] wake_mac = "02:00:00:00:00:01"` (the brain box's network card on the link), the firewall
sends that card a Wake-on-LAN packet each time it switches the brain online: by hand, from the CLI or at
the window's start. It goes from `swirlgate-brain-wake.service`, a small unit started by
`swirlgate-brain-wake.path`, as UDP to port 9 of the directed broadcast of `[brain] network`, three times
one second apart, and is audited as `brain.wake`. The console itself still sends nothing to the network.

For the packet to wake the box:

- turn on Wake-on-LAN (often *Power On By PCI-E* or *Wake on LAN*) in the box's BIOS or UEFI, and turn off
  *deep sleep* / *ErP* modes that cut the card's power;
- turn it on in the network card too, and keep it on across reboots: `ethtool -s <nic> wol g` (`sudo apt install ethtool` first if the brain box lacks it; on Debian a
  `.link` file with `WakeOnLan=magic` in `/etc/systemd/network/` does it for good);
- the cable on the link (or the inside network on a `lan` link) must reach that card; Wake-on-LAN over Wi-Fi
  rarely works.

The firewall **never powers the brain box off**: that would be power over another machine. Shut it down on
the box itself (or with its own timer) when you switch it offline.

### What the agent does

The agent reads the switch from every heartbeat's answer (a firewall from before the switch counts as
online).

- **Offline**, it does nothing but a slow heartbeat, once a minute instead of every 15 seconds, so the
  firewall knows the box is on. No checkup, no monitoring, no digest and no model call. Work that was
  already running when you switched it off is left to end; the firewall refuses its next tool. The model
  settings it had stay in memory.
- **Online** is a fresh start, in this order, each step after the one before it has ended (well or not):
  the model settings and the model's check, then the [first checkup](#the-first-checkup), then the
  **catch-up digest** below, then the usual schedule. Monitoring waits only for the model's check (so it
  knows whether there is a model), not for the checkup and the catch-up digest: those are model calls that
  can take minutes, and the firewall is watched meanwhile.

    When the model's check fails (after a cold
  boot the model server is often still loading), the agent asks again every 15 seconds for up to **4
  minutes** before it goes on with the digest without the model; monitoring does not wait for that, and neither
  does the first checkup: its findings need no model, so it goes out after the model's first try, as the plain
  checkup. When the model answers within those 4 minutes and the plain checkup had something to explain (a warning
  or more), it is made once more, with the model's summary and first step: two checkup reports for that start.

    Restarting the agent while
  the brain is online counts as a fresh start too, with two differences: the catch-up digest is not sent again
  for the same online period, and what it already judged is not news.
  The incidents it keeps ([What you receive](brain-messages.md#what-you-receive)) are not triaged or notified again unless their evidence grows, and a restart
  during defense goes on with defense's own clock (when it began, when it was last renewed) when the agent was
  down for less than a renewal period (15 minutes); after a longer stop that clock starts again.

    **Upgrading from an older version** during a defense is the same: an older agent kept no defense clock and no
  catch-up period on disk, so the new agent takes the clock from the firewall (when its defense began or was
  last renewed), counts every incident already triaged at its present score as looked at, and does not catch
  up again on the online period that began before it started: nothing is triaged or sent twice.

- Its log has one line per change, `offline` or `online` with since when, never one per heartbeat.
- `swirlagent status` says it in one line: *Firewall says: online since 07:00*, or *offline since 08:30
  (switched off on the firewall — nothing to fix here)*.

**The catch-up digest.** Once per online period (also across restarts of the agent: which period it has
dealt with is kept in `digest.json`), when the brain was offline before, a model is set and
it is not known to be down, the model writes a [digest](brain-model.md#what-the-model-does-and-does-not-do) of the
time the brain was away: what needs you now first, then what happened meanwhile.

The agent hands it the
exact away period (from, until, minutes) and the timed actions with their times (which run until when, which
ended and how), and asks it to describe the present only from evidence newer than the newest action: an alert
or scan window reaches back past an isolation, and what it shows from before is history, not *still attacking*.

It is a `digest`
report like the daily one, and a `warn` or `urgent` one is also sent to you — **only when the break holds something
you have not been told**: before asking, the agent reads the firewall's alerts since the brain went offline and
Zeek's scans, and calls it news only when a severity-1 or 2 rule (not one of an informational or policy class, as for incidents: [A rule's class weighs too](brain-monitoring.md#a-rules-class-weighs-too)), a CrowdSec ban of its own made since then, or a
scan over the `zeek.scan` thresholds involves an inside host that is not the host of an incident already told to
you (a verdict you were sent, a rule's message, an action).

Otherwise the digest is a report only, whatever
severity the model gives, and its packet says `quiet` and lists those incidents (`already_told`): a scan you had
already been sent does not come back as *NEEDS YOU NOW*, and a three-minute break with nothing in it sends nothing.

A quiet catch-up within 10 minutes of the previous catch-up is not made at all (no model call, no report), so
switching the brain off and on again and again does not use the hour's reports on "nothing new". A catch-up whose
model gave no answer made no digest, so it does not hold the next one back.

When the firewall cannot be read at all, the catch-up is sent as before. A quiet catch-up never counts as the
day's digest. It counts as that day's digest
only when it comes in the `digest_hour` itself and its message reached you: a catch-up after midnight (an agent
start, the brain switched online) leaves the day's digest to come at its hour as usual.

The firewall's alerts can only be read **24 hours
back**: after a longer absence the digest says that the time before is not covered.

## The first checkup

The moment a brain is paired and its first heartbeat is answered, it looks the firewall over and tells you
what it found, **the urgent things first**. This is a fixed list of rules, not a model: it works before any
model is configured, and the same box always gets the same answer. It needs the groups `health` and
`alerts` (and `notify`, to be told by message); a group that is not ticked is not a failure, the checkup says
*Could not read backups* (or whichever) as a note and goes on with the rest.

| Reported as | When |
|---|---|
| **Urgent** | a doctor check **fails** (the firewall's, or [the brain's own](brain-troubleshooting.md#hardening-the-brain)) · an uplink has a link but no address or no default route · a swirlgate unit or an enabled add-on has **failed** · a filesystem is **95 %** full or more · an OS rollback is staged and not yet booted |
| **Warning** | a doctor check warns (either box's) · security updates are pending (7 days or more, when the firewall says how long; otherwise any) · a reboot is needed · no backup is configured, or the newest is **older than 3 days**, or the last run failed · a filesystem is **85 %** full or more · memory is **90 %** used or more · a temperature is **85 °C** or more · a unit keeps restarting |
| **Note** | the brain's own doctor has not run for a day · other updates are pending · timed actions are running (how many) · the brain is not in management mode (since when, and why) |

It runs once after the first answered heartbeat of every start of the agent (so right after pairing), then
every 6 hours, and whenever you run it by hand:

```
sudo swirlagent checkup
```

which prints the findings, urgent first, and exits **0** (nothing, or notes only), **1** (a warning), **2**
(something urgent) or **3** (it could not run: not paired, token unreadable, firewall unreachable, or the
firewall refused every read, as it does while the brain is switched offline: *The firewall refused the reads:
&lt;why&gt;. Nothing was told, and the last checkup's findings are kept.*). It needs `sudo` because it reads the brain's token. `--no-send` only prints. Its last
line says what really reached the firewall: *Told the firewall (report, notification)*, or what was *not taken*.

A doctor warning you have [accepted](../explanation/hardening.md#in-place-accepted-warnings) on the firewall is not a finding: it is
left out of the list, of what the model reads (so it is never "Do this first"), of the notification and of the
"Resolved" line, and the daily digest names it once as accepted, with who accepted it and when. When the acceptance
is withdrawn, or the check finds something else and so warns again, it is a new finding like any other. A failing
check is never accepted, and a firewall that does not say which warnings are accepted (0.0.60) is read as before:
every warning is a warning.

The brain box itself is part of it: what the last `swirlagent doctor` found (see
[Hardening the brain](brain-troubleshooting.md#hardening-the-brain)) joins the list as findings named `brain.<check>`, a failure
as urgent and a warning as a warning.

What you get:

- **A report** on **Add-ons → Brain → Reports**, every time: *Checkup: 1 urgent, 3 warnings*, with one line
  per finding and what to do about it. The report also lists, once, what was found last time and is gone
  (*Resolved since the last checkup*). Something that could not be read this time (*Could not read …*) is not
  resolved: what it showed last time stays open (*Not read this time, so still open from the last checkup*) and
  is not announced as new when it can be read again. A checkup in which every read was refused tells nothing
  and changes nothing. A run of the agent's own schedule (not `swirlagent checkup`, which always reports) that finds
  nothing new and nothing resolved within 10 minutes of the last one reports nothing, so a brain switched offline
  and online again and again does not use the hour's 30 reports on the same checkup.
- **One notification** through your [channels](notifications.md), only for findings that are **new** since the
  last checkup (a known one that got worse counts as new), urgent first, at the worst new severity;
  nothing when nothing is new. The first checkup after pairing counts everything as new, so you hear at once
  what is wrong with the box. Resolved findings are never announced by message.

The agent remembers the last checkup in `/var/lib/swirlagent/checkup.json` (finding codes, severities and
titles, no details, and the model's last *Do this first* with a hash of the findings it was given for); `sudo swirlagent unpair` deletes it, and a missing or damaged file just means "first
checkup". Text that a device or a person chose (the reason for a mode, say) is only ever in a finding's
detail, fenced as untrusted, never in its title.

Acting on a finding is not part of the checkup. With a
[model](brain-model.md#what-the-model-does-and-does-not-do) set, a checkup that has a warning also gets a short summary and a
first step after the list, marked as the model's words.
