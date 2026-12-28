# Running the scanner on your laptop

Since Dec 23 the scanner runs on your Windows laptop instead of GitHub Actions (GitHub asked for
the automation to come off Actions). It works the same way: it scans Meta's repos, judges leads
with free Groq, and opens lead Issues in your private `bugbounty` repo. Your free Claude reviewer
keeps working as before.

## What it uses

- **RAM:** at most 2 GB (a hard limit on WSL), usually under 1 GB. The biggest user is CodeQL, capped at 800 MB of Java memory (it peaks near 1 GB); without the cap it
  takes up to about 1.4 GB for under a minute per repo; lighter Java settings cut that by 7 to 17%
  with the same results. **Show RAM and CPU use** on the dot shows each tool's numbers.
- **CPU:** at most 2 cores, at the lowest priority.
- **Disk:** about 5 GB for Linux and the tools, plus one repo at a time while it is scanned.
  Each copy is deleted when its repo is done. A repo whose download takes over 15 minutes or is
  over 1 GB is downloaded again as code and config only (no models, data, images or docs), up to
  3 GB, when 6 GB of disk is free; a 1.8 GB repo came to 173 MB. If even that fails, its dependency
  files are read straight from GitHub. Leads outside Meta's listed orgs stay "ask Meta first".
- **Giving RAM back:** once Linux is idle, Windows gets back the memory it was only keeping as a
  file cache (this costs no scan time). After an update, run `wsl --shutdown` once for it to apply.
- **Internet:** it downloads each repo it scans. Fine on Wi-Fi; heavy on a capped plan.
- **Closing Ubuntu windows:** if the scanner is ended from outside (not by Stop), the dot starts it
  again by itself, at most 5 times an hour, and only after it has seen it running.
- **Updates:** it fetches new scanner code every 6 hours and restarts itself on the spot when
  the runner changes, so you never need to press Stop and Start for an update.
- **Rounds (Dec 28):** once every repo has had its first scan and AI read, each Start runs one
  round: it looks at every repo's latest version, scans only the changed and new ones, and once a
  week also rechecks every repo's package names, domains, buckets and docs-site addresses (no
  download). Then it opens a short "Scanner round done" note in your private repo, so your phone
  pings like a lead alert, stops by itself and shuts WSL down to give its RAM back. The note says
  "no changes" or what it scanned, how many leads it sent, and anything only you can fix. Each note
  closes the one before it. Before the first pass is done it keeps going as before.
- **Aimed AI read (Dec 28):** after each batch, the free AI reads each repo's riskiest files
  (workflows, request handlers, auth and crypto, firmware settings, command and deserialization
  code, C parsers, mobile code) with a checklist for that kind of file, straight from GitHub with no
  download. A file is read again only when it changes. The free Groq quota covers about 30 to 40
  files a day. `COVERAGE.md` lists every bug type and what covers it.
- **Watch list (Dec 28):** leads below the bar for an Issue now reach the private repo, and the
  review folder's WATCH.md shows the best 25 of the last two weeks for your free Claude reviewer.
- **Docs sites and packages (Dec 28):** it also checks the web address each repo's docs settings
  name (taken over if it points at a hosting service with no site there any more), and what each
  repo's npm and PyPI packages ship (keys or credential files that aren't in the repo).

It works in **20-minute batches**: after 20 minutes it starts no new repo, but the repo it is on
gets to finish (with a safety cap of 60 more minutes). The **big scan** runs only when you right-click the dot and choose **Run big scan now**: up to
90 minutes for Meta's main repos, then up to 90 for Facebook Research, with the heavy checks (the
full-history secret scan and CodeQL on medium-sized repos). Pick a time the laptop is free. All these
times count only while it is running, so a freeze or a sleeping laptop doesn't use them up.

## One-time setup (about 20 minutes)

1. **Make a GitHub token.** github.com > your picture > Settings > Developer settings >
   Personal access tokens > Fine-grained tokens > Generate new token.
   - Expiration: 90 days. Repository access: only `bugbounty` and `bugbounty-fuzz`.
   - Permissions: Contents **Read and write**, Issues **Read and write**.
   - Copy the token. You paste it in step 4.
2. **Turn on WSL.** Open PowerShell as administrator and run `wsl --install`. Restart Windows.
   Ubuntu opens by itself after the restart: pick a username and password.
   (If it says virtualization is off, turn it on in your laptop's BIOS first.)
3. **Have your Groq keys ready** (console.groq.com > API Keys). Up to 4; empty is fine for the rest.
4. **Run the setup** in the Ubuntu window:

   ```
   bash <(curl -fsSL https://raw.githubusercontent.com/ryanvarghismathews/bugbounty-fuzz/main/laptop/bootstrap.sh)
   ```

   Paste the GitHub token and Groq keys when asked (nothing shows while you type).
   It asks for your Ubuntu password once, to install Python and git. At the end it runs a
   **self-check**: a PASS / FAIL line for the token, each Groq key, every tool and a test push.
   Fix any FAIL line it shows, then run the check again from the tray icon.
5. **Apply the 2 GB limit:** in PowerShell run `wsl --shutdown`, then restart Windows.

After the restart a small grey dot appears by the clock (click the `^` arrow if it is hidden).
**Nothing scans until you click it and choose Start.** After every restart it is off again.

## When it finds a bug

Each lead that passes every check opens an Issue in your private `bugbounty` repo and tags you.
The laptop posts as you (with your token), and GitHub doesn't tell you about your own activity
unless you ask it to. So turn this on once: github.com > your picture > **Settings** >
**Notifications** > under Email, tick **Include your own updates**. Then every new lead Issue
reaches your email.

To get a phone alert too (tested Dec 24): in Gmail on the web, make a filter for
`from:notifications@github.com subject:ryanvarghismathews/bugbounty` that applies the label
**Bug leads**, never sends it to Spam, and categorizes it as **Primary** (in the Updates tab it
doesn't ping). Then in the Gmail phone app: Settings > your account > Manage labels > Bug leads >
Label notifications on, Notify for every message.

## The tray icon

- **Green:** running. **Blue:** frozen. **Grey:** stopped. **Red:** needs you. A Windows pop-up
  says why, for example your GitHub token expired or Groq refused a key. It turns green again by
  itself once the problem is fixed.
- **Double-click:** freeze or resume.
- **Freeze:** stops on the spot. No CPU, no internet. It keeps its RAM so it resumes instantly.
- **Resume:** carries on from exactly where it froze.
- **Start:** the only way a scan begins. It runs until you click Freeze or Stop.
- **Stop:** ends it and frees the RAM. It stays off, also after a restart, until you click Start.
- **Freeze on battery** (on by default): freezes while unplugged, resumes when plugged in.
- **Freeze on mobile data** (on by default): freezes on a phone hotspot or any network Windows marks
  as metered, resumes when you're back on normal Wi-Fi. If a hotspot isn't caught, open Settings >
  Network > that Wi-Fi > turn on **Metered connection**.
- If you press **Resume** while on battery or mobile data, it stays running until that ends.
- **Run self-check:** the same PASS / FAIL list as at setup.
- **Run big scan now:** queues the big scan; it starts after the batch it's on (or right away if
  stopped). Stop keeps it queued for the next Start.
- **Send test alert:** opens a test lead on GitHub, so your phone should ping within a minute or
  two; it closes itself a minute later. Use it after any Gmail or GitHub setting change.
- **Show recent log:** the last 40 lines of what it did.
- **Show errors:** the last 40 error and alert lines. They're kept in their own file, so they stay
  even after the log is trimmed.
- **Show when it stopped or slept:** every start, stop, freeze and resume with its reason (you,
  battery, mobile data), plus the times the laptop slept or Windows restarted. Times are UTC. The
  same list is saved to your private repo (state/laptop/events.txt) with each save.
- **Show RAM and CPU use:** each tool's peak RAM and CPU use, for the last batch and the highest
  seen so far, for both scan pipelines.
- **Run test drill (about 10 minutes):** scans a test repo with 7 planted bugs and 7 safe
  look-alikes, with the real tools and the real AI judge, and shows "caught X of 7, false alarms Y
  of 7". It opens nothing on GitHub and uses about 20,000 Groq tokens. Stop the scanner first.
- **Run before/after test (about 30 minutes):** downloads one repo and scans it three times: with the
  old memory settings, the new ones, and the new ones with CodeQL on one thread. It shows each
  tool's RAM, CPU and time side by side. It uses no AI tokens. Stop the scanner first.

It cleans up after itself: each repo is deleted once it's checked, result files are deleted once
they're saved in your private repo, the log stays under 10 MB, and setup's download cache is
cleared once. The tools (about 5 GB) stay, because every scan needs them.

While a scan runs, the laptop doesn't go to sleep on its idle timer (the screen still turns off).
Closing the lid, shutting down, Freeze, Stop, or the battery / mobile-data freeze let it sleep as usual.

Shutting the laptop down mid-scan is fine: it carries on from the last finished repo. Freezing
or sleeping continues from the exact spot.

## Changing keys or updating tools

Run the setup command again. To change keys: `ASK_KEYS=1 bash <(curl ...)` (same command with
`ASK_KEYS=1 ` in front). Your scan progress is kept, and it is also backed up into the private
repo (`state/laptop/`) after every pass.

## Removing it

In PowerShell: `wsl --unregister Ubuntu` (deletes the Linux side and everything in it). Then delete
`BugBountyScanner.vbs` from your Startup folder (`Win + R`, type `shell:startup`) and the
`BugBountyScanner` folder in `%APPDATA%`. Delete the GitHub token on GitHub too.
