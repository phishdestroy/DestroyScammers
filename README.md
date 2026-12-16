<p align="center"><picture><source media="(max-width: 600px) and (prefers-reduced-motion: reduce)" srcset="assets/readme-polish/hero-mobile-poster.webp" /><source media="(prefers-reduced-motion: reduce)" srcset="assets/readme-polish/hero-poster.webp" /><source media="(max-width: 600px)" srcset="assets/readme-polish/hero-mobile.webp" /><img src="assets/readme-polish/hero.webp" width="100%" alt="DestroyScammers — animated evidence and infrastructure graph" /></picture></p>

# DestroyScammers

**Follow the domains. Connect the infrastructure. Preserve the evidence.**

DestroyScammers is an open-source phishing intelligence dashboard from PhishDestroy. Explore domain records, threat detections, registrar information and infrastructure relationships to support crypto scam research and fraud investigations.

<p align="center">
<a href="https://phishdestroy.github.io/DestroyScammers/"><img src="assets/readme-polish/dashboard.svg" width="248" height="56" alt="OPEN DASHBOARD: Explore the intelligence" /></a>
<a href="scripts/README.md"><img src="assets/readme-polish/scripts.svg" width="248" height="56" alt="OSINT SCRIPTS: Collection &amp; analysis" /></a>
<a href="https://github.com/phishdestroy/ScamIntelLogs"><img src="assets/readme-polish/archive.svg" width="248" height="56" alt="EVIDENCE ARCHIVE: Operation records" /></a>
</p>

<p align="center"><img src="https://readme-typing-svg.demolab.com?font=Fira+Code&amp;pause=1000&amp;color=F70003&amp;width=435&amp;lines=Crime+Grows+in+Silence." alt="Crime Grows in Silence." /></p>

<p align="center">
<a href="https://github.com/phishdestroy/DestroyScammers/stargazers"><img src="https://img.shields.io/github/stars/phishdestroy/DestroyScammers?style=flat-square&amp;label=Stars&amp;color=525d73&amp;labelColor=202832" alt="GitHub stars" /></a>
<a href="https://github.com/phishdestroy/DestroyScammers/network/members"><img src="https://img.shields.io/github/forks/phishdestroy/DestroyScammers?style=flat-square&amp;label=Forks&amp;color=525d73&amp;labelColor=202832" alt="GitHub forks" /></a>
<a href="https://github.com/phishdestroy/DestroyScammers/commits/main"><img src="https://img.shields.io/github/last-commit/phishdestroy/DestroyScammers?style=flat-square&amp;label=Updated&amp;color=525d73&amp;labelColor=202832" alt="Last commit" /></a>
</p>



<p align="center"><img src="assets/readme-polish/divider.svg" width="100%" alt="" /></p>

## Find your starting point

| View | What you can do |
|---|---|
| **Dashboard** | Review the loaded dataset, detection totals and highlighted records. |
| **Threat Actors** | Explore the records and the domain evidence associated with them. |
| **Threats** | Filter domain detections by type and registrar, then follow source references. |
| **Relationship Graph** | Explore the connections represented in the dataset. |

Use the dashboard's search field to begin with a domain. The displayed totals reflect the dataset currently loaded in your browser.

<p align="center"><img src="assets/readme-polish/divider.svg" width="100%" alt="" /></p>

## Investigation workflow

1. **Start with an indicator.** Record the reported domain, URL or transaction reference and when it was observed.
2. **Follow the sources.** Review available scans, historical pages, detection results and registrar records from the dashboard.
3. **Preserve what you use.** Save source links, timestamps, screenshots and the relevant repository revision with your notes.
4. **Build the report.** Explain the sequence of events, attach supporting artifacts and retain the report or case reference.

For chat exports, panel artifacts and operation-specific evidence, use [ScamIntelLogs](https://github.com/phishdestroy/ScamIntelLogs). For a domain blocklist, use [destroylist](https://github.com/phishdestroy/destroylist).

<details>
<summary><img src="assets/readme-polish/section-01.svg" width="26" height="24" alt="" />&nbsp; <strong>Run the dashboard locally</strong></summary>

The dashboard is a static site. A local HTTP server is needed to load its JSON data.

```bash
git clone https://github.com/phishdestroy/DestroyScammers.git
cd DestroyScammers
python -m http.server 8000
```

Open **http://localhost:8000/** in your browser. Run the server from the repository root so that `css/`, `js/` and `data/` resolve correctly.

For separate collection utilities, see the [OSINT scripts guide](scripts/README.md). Those tools have their own dependencies and API-key requirements.

</details>

<p align="center"><img src="assets/readme-polish/divider.svg" width="100%" alt="" /></p>

## Case studies and research notes

Explore case accounts, investigation tools and guidance on preserving evidence and reporting fraud. Expand a section to read more.

> **Scammers aren’t hackers — and this dashboard proves it.**

<details>
<summary><img src="assets/readme-polish/section-02.svg" width="26" height="24" alt="" />&nbsp; <strong>Important Notice</strong></summary>

## <img src="https://raw.githubusercontent.com/Tarikul-Islam-Anik/Telegram-Animated-Emojis/main/Objects/Card%20Index%20Dividers.webp" alt="Card Index Dividers" width="25" height="25" />  Important Notice

This dashboard — no, it's not a leak, no, these are not "random people."

These are my correspondents — it is important for you to understand that legally these people are not strangers to me, and each of these actors received an email from me at least once in the last few months with a request to stop their activity.

**Prior correspondence documents notice; it does not by itself make the GDPR inapplicable.** The evidence and the basis for publishing it are separate questions.

I warned these users that their documented actions would be published. Factual errors and privacy concerns can be reported through [our correction and security process](SECURITY.md).

---

</details>

<details>
<summary><img src="assets/readme-polish/section-03.svg" width="26" height="24" alt="" />&nbsp; <strong>The Reality About Scammers</strong></summary>

## 🎯 The Reality About Scammers

<p align="center">
<a href="https://git.io/typing-svg"><img src="https://readme-typing-svg.demolab.com?font=Fira+Code&amp;pause=1000&amp;color=F70003&amp;width=435&amp;lines=Crime+Grows+in+Silence." alt="Crime Grows in Silence." /></a>
</p>

Well, let's talk about scammers and phishers. Sounds unpleasant, right?

If a victim hears that the scammer is from <img src="https://raw.githubusercontent.com/Tarikul-Islam-Anik/Telegram-Animated-Emojis/main/Flags/Flag%20Nigeria.webp" alt="Flag Nigeria" width="25" height="25" /> <img src="https://raw.githubusercontent.com/Tarikul-Islam-Anik/Telegram-Animated-Emojis/main/Flags/Flag%20Russia.webp" alt="Flag Russia" width="25" height="25" /> , Belarus, or <img src="https://raw.githubusercontent.com/Tarikul-Islam-Anik/Telegram-Animated-Emojis/main/Flags/Flag%20Ukraine.webp" alt="Flag Ukraine" width="25" height="25" />  — many hesitate to continue the investigation. But why?

<div align="center">

### 💀 Do you seriously think that scammers — who don't pay taxes — are needed by their country somehow?

### No, they are not.

</div>

It just so happened that I witnessed several cases — an airdrop drainer operated by actors from Russia, and the victims were from England, Australia, and the USA. All these cases were successful, and I decided to share this information with you.

<div align="center">

### 📢 My message is: **DO NOT STAY SILENT** if you were robbed
### Your silence is one of the reasons crime grows.

</div>

---

</details>

<p align="center"><img src="assets/readme-polish/divider.svg" width="100%" alt="" /></p>

<details>
<summary><img src="assets/readme-polish/section-04.svg" width="26" height="24" alt="" />&nbsp; <strong>Who Are These Scammers?</strong></summary>

## <img src="https://raw.githubusercontent.com/Tarikul-Islam-Anik/Telegram-Animated-Emojis/main/Animals%20and%20Nature/Mouse%20Face.webp" alt="Mouse Face" width="25" height="25" />  Who Are These Scammers?

Yes, relations between countries may be tense, but it's important to understand that **scammers are not the government**.

They are **frightened mice** — not real people — they are scared of their own shadow, scared of their own actions.

> **One of them even begged.**

It's important to gather evidence and identify your scammer. Once you have that, you can plan a solution.

---

</details>

<details>
<summary><img src="assets/readme-polish/section-05.svg" width="26" height="24" alt="" />&nbsp; <strong>Real Cases I Witnessed</strong></summary>

## 📋 Real Cases I Witnessed
[![Don’t play hero — report it properly.](https://readme-typing-svg.demolab.com?font=Fira+Code&pause=1000&color=F70003&width=435&lines=Don%E2%80%99t+play+hero+%E2%80%94+report+it+properly.)](https://git.io/typing-svg)

| 🌍 Case | 📝 What Happened | ✅ Result |
|---------|------------------|-----------|
| <img src="https://raw.githubusercontent.com/Tarikul-Islam-Anik/Telegram-Animated-Emojis/main/Flags/Flag%20United%20Arab%20Emirates.webp" alt="Flag United Arab Emirates" width="25" height="25" />  **Dubai** | Scammer flew to Dubai, where a case was already opened | **Detained at the airport. Situation resolved with the victim's representatives.** |
| 🇰🇿 **Kazakhstan** | US citizen victim. Case transferred to Kazakhstan → Case opened → Request initiated to  <img src="https://raw.githubusercontent.com/Tarikul-Islam-Anik/Telegram-Animated-Emojis/main/Flags/Flag%20Russia.webp" alt="Flag Russia" width="25" height="25" /> Russia → Hacker arrested with search | **Victim got their money back. Scammer received NO protection.** |

<details>
<summary><b>📖 More details about the Kazakhstan case</b></summary>

<br>

I hope I can write this — the victim was a US citizen. I won't recommend any services or anything, especially my own — because I **do not provide any services**.

So, officially the victim transferred their case to a person in Kazakhstan — a case was opened, a request was initiated to Russia, and the hacker was arrested with a search. Russia also had questions for him, so there was no extradition to Kazakhstan.

We won't go into details — what matters is the essence:
- ✅ **The victim got their money back**
- ❌ **The scammer received no protection from his country — quite the opposite**

</details>
<details>
<summary><b><img src="https://raw.githubusercontent.com/Tarikul-Islam-Anik/Telegram-Animated-Emojis/main/Flags/Flag%20United%20Arab%20Emirates.webp" alt="Flag United Arab Emirates" width="25" height="25" />  More details about the Dubai case</b></summary>
Another case was resolved through Dubai — not because the scam happened there, but because the scammer eventually flew into the UAE, where the complaint had already been filed.

The victim was an older man who lost his entire savings after believing a “x2 airdrop” promoted under the name of a well-known media personality. The scammers walked him through every step in support chats, convincing him to send his full Coinbase balance and then the rest of his money from his bank account. For him, this was devastating — he genuinely believed in the promise, especially during a difficult period of his life.

He spent his final days worried that he would leave nothing to his grandchildren. He repeatedly visited his local police, talked about the mistake, and blamed himself for being “too naive”. For his son, the case became a matter of principle: the scammer had exploited a vulnerable person with precision and patience, and the loss was not only six figures in crypto but also included funds tied to their home.

The digital trail pointed directly to Russia. The scammer slipped several times — including typing in the wrong keyboard layout — which helped confirm the identity.

At one point, the son even considered flying to Russia to file a report in person. But things changed when relatives monitoring the scammer’s social media noticed that he was traveling to Dubai.  
The son had a legal and stable residency-linked status in the UAE due to business connections, which allowed him to file a complaint directly through the UAE system.

He submitted the case, traveled to Dubai, and contacted local lawyers willing to handle a case involving a foreign national.

When the scammer landed in the UAE, the complaint was already active.  
That was enough:

- **The complaint was formally accepted in the UAE**
- **The scammer was detained upon arrival**
- **The case was processed under UAE jurisdiction**
- **His nationality and distance did not protect him**
</details>



<details>
<summary><b><img src="https://raw.githubusercontent.com/Tarikul-Islam-Anik/Telegram-Animated-Emojis/main/Flags/Flag%20Russia.webp" alt="Flag Russia" width="25" height="25" />  Russia Is Not Isolated — How Requests Really Get Processed</b></summary>

People often think that scamming victims from “unfriendly” countries is somehow safe. It isn’t.  
Crypto has no borders, and victims are not stupid — they can transfer their case to people in countries that actively cooperate with Russia. And there are many of these countries.

Russia is not North Korea, and even North Korea isn’t truly isolated. Russia has active legal cooperation with a long list of states, especially under the Minsk Convention and bilateral treaties.  
When a request comes from these countries, Russia processes it — searches, interrogations, asset freezes, and cross-border investigations happen regularly.

This includes:
Azerbaijan, Armenia, Belarus, Kazakhstan, Kyrgyzstan, Tajikistan, Turkmenistan, Uzbekistan — plus China, India, Türkiye, UAE, Iran, Vietnam, Mongolia, Argentina, Brazil, Cuba, Algeria, Egypt

Your passport doesn’t matter.  
A Russian tourist abroad can become a victim. A foreign victim can transfer their case to a country friendly to them. The stolen crypto can be tracked from anywhere.  
Jurisdiction follows the evidence — not your illusions.

Some scammers believe they live in an isolated bubble or that "local loyalty" protects them. That is a fantasy.  
International cooperation exists everywhere, and it hits harder than any local case.

But the most important part is this:

To trigger any international request, you must have an open case in your country.  
Without that, no cross-border action will ever start.

Do not pay “recovery scammers”. Do not rely on promises.  
Understand your case, collect evidence, and act quickly — time matters.  
A scammer can disappear, spend the funds, end up arrested for another crime, or simply vanish.

Most victims want their money back, not revenge.  
And the only real path to that is proper reporting, real evidence, and refusing to waste time on fake “helpers”.

</details>

---

</details>

<details>
<summary><img src="assets/readme-polish/section-06.svg" width="26" height="24" alt="" />&nbsp; <strong>Message to Everyone</strong></summary>

## 💬 Message to Everyone

<div align="center">

### Please understand this: **do not forgive them** — talk about it.

</div>

Do not stay silent — speak up and report it.  
Scammers rely on victims being quiet, not on any real protection.

And for scammers: if you think your circles, chats, or “arbitration scenes” keep secrets — they don’t.  
People talk. Mistakes slip. Information leaks.  
Your own environment is often the first place where your identity surfaces.

---

</details>

<p align="center"><img src="assets/readme-polish/divider.svg" width="100%" alt="" /></p>

<details>
<summary><img src="assets/readme-polish/section-07.svg" width="26" height="24" alt="" />&nbsp; <strong>The Moral of This Story</strong></summary>

## <img src="https://raw.githubusercontent.com/Tarikul-Islam-Anik/Telegram-Animated-Emojis/main/Objects/Newspaper.webp" alt="Newspaper" width="25" height="25" />  The Moral of This Story

```
╔════════════════════════════════════════════════════════════════════════╗
║                                                                        ║
║   A scammer ends up in jail.                                           ║
║                                                                        ║
║   Robbing non-Russians is not "patriotism."                            ║
║                                                                        ║
║   You are useful to no one, and no one will protect you —              ║
║   not from an American citizen, not from anyone.                       ║
║                                                                        ║
║   These fat mice are easier to crush and hold accountable              ║
║   than they think.                                                     ║
║                                                                        ║
║   They don't pay taxes, they are parasites.                            ║
║                                                                        ║
║   You think you're "high-level"? No.                                   ║
║   State-sponsored ransomware groups (real APT operators)               ║
║   play in a completely different league.                               ║
║                                                                        ║
║   You are just thieves far below the level you pretend                 ║
║   to compare yourselves to.                                            ║
║                                                                        ║
║   And you think the country will protect a bunch of useless            ║
║   scammers? Let's see.                                                 ║
║                                                                        ║
╚════════════════════════════════════════════════════════════════════════╝
```

---

</details>

<details>
<summary><img src="assets/readme-polish/section-08.svg" width="26" height="24" alt="" />&nbsp; <strong>Tools Used</strong></summary>

## <img src="https://raw.githubusercontent.com/Tarikul-Islam-Anik/Telegram-Animated-Emojis/main/Objects/Microscope.webp" alt="Microscope" width="25" height="25" />  Tools Used

What tools did I use for the dashboard? Only **legal tools** paid for with my own money:

| Tool | Link | Purpose |
|------|------|----------|
| 🔎 **WHOXY** | https://www.whoxy.com/ | WHOIS intelligence, registrar data, domain history |
| 📷 **urlscan.io** | https://urlscan.io/ | Live scans, screenshots, DOM extraction, JS artifacts |
| 🗂️ **Destroylist dataset** | https://github.com/phishdestroy/destroylist | Massive dataset of malicious domains & OSINT indicators |
| 🏛️ **Wayback Machine** | https://web.archive.org/ | Historical snapshots of scam/phishing sites |
| 🧬 **VirusTotal** | https://www.virustotal.com/ | Multi-engine URL/domain detection, passive DNS |
| 🕵️ **GHunt** | https://github.com/mxrch/GHunt | Google OSINT (Play Store, accounts, metadata leaks) |
| 🌐 **Censys** | https://search.censys.io/ | SSL certificates, IP-hosting correlations |
| 🔍 **Shodan** | https://www.shodan.io/ | Infrastructure fingerprinting, exposed services |
| 📡 **AbuseIPDB** | https://www.abuseipdb.com/ | IP reputation scoring |
| 📑 **Wayback Machine API** | https://archive.org/help/wayback_api.php | Automated archival lookups |

<details>
<summary><b>🏢 Registrar Reality</b></summary>


Some registrars occasionally reply to us on Twitter — for example, NameSilo, WebNIC, NiceNIC and others — trying to imply that reports are “handled” and that they actively work with abuse teams.

The real picture is very different.

When a scammer-controlled domain gets reported once and banned, the same registrar continues to host:
- dozens of new domains,
- hundreds of already existing domains,
- all tied to the same malicious operator,
- all with identical phishing or drainer code.

If you inspect timestamps and account activity, it becomes clear:

**Registrars do not re-check the client, do not audit their accounts, and do not block the infrastructure — even after proven malicious activity.**

They simply process one report, remove one domain, and allow the scammer to continue operating freely.

In other words:

**They are not “fighting fraud”. They are part of the fraudster’s infrastructure.**
</details>

---

</details>

<details>
<summary><img src="assets/readme-polish/section-09.svg" width="26" height="24" alt="" />&nbsp; <strong>Roadmap</strong></summary>

## <img src="https://raw.githubusercontent.com/Tarikul-Islam-Anik/Telegram-Animated-Emojis/main/Symbols/New%20Button.webp" alt="New Button" width="25" height="25" />  Roadmap

I may add more scammers, more information, more functions — but it turned out to be harder than I expected and took a lot of time.

I also want to make a tool (it already exists privately) for collecting evidence — to show you how phishing sites or popular drainers expose the scammer's data and various information that helps identify them.

### Planned Content:

| # | Topic | Description |
|---|-------|-------------|
| <img src="https://raw.githubusercontent.com/Tarikul-Islam-Anik/Animated-Fluent-Emojis/master/Emojis/Symbols/Keycap%20Digit%20One.png" alt="Keycap Digit One" width="25" height="25" />  | **Domain Attribution** | How simple it is to identify the mice through domains *(this dashboard)* |
| <img src="https://raw.githubusercontent.com/Tarikul-Islam-Anik/Animated-Fluent-Emojis/master/Emojis/Symbols/Keycap%20Digit%20Two.png" alt="Keycap Digit Two" width="25" height="25" />  | **Evidence Collection** | Through code, web archives, and scans when banning phishing sites |
| <img src="https://raw.githubusercontent.com/Tarikul-Islam-Anik/Animated-Fluent-Emojis/master/Emojis/Symbols/Keycap%20Digit%20Three.png" alt="Keycap Digit Three" width="25" height="25" />  | **Financial Tracing** | How bridges, exchanges, and mixers can be identified and funds traced |

---

</details>

<p align="center"><img src="assets/readme-polish/divider.svg" width="100%" alt="" /></p>

<details>
<summary><img src="assets/readme-polish/section-10.svg" width="26" height="24" alt="" />&nbsp; <strong>Message for Victims</strong></summary>

## <img src="https://raw.githubusercontent.com/Tarikul-Islam-Anik/Animated-Fluent-Emojis/master/Emojis/Symbols/SOS%20Button.png" alt="SOS Button" width="25" height="25" />  Message for Victims

<table>
<tr>
<td width="50%">

### <img src="https://raw.githubusercontent.com/Tarikul-Islam-Anik/Telegram-Animated-Emojis/main/Symbols/Cross%20Mark.webp" alt="Cross Mark" width="25" height="25" />  DO NOT

- **Stay silent** about theft
- **Trust "recovery scammers"**
- **Pay for "getting your money back"** — they are lying
- **Believe anyone who gives "guarantees"** — they are liars

</td>
<td width="50%">

### <img src="https://raw.githubusercontent.com/Tarikul-Islam-Anik/Telegram-Animated-Emojis/main/Symbols/Check%20Mark%20Button.webp" alt="Check Mark Button" width="25" height="25" />  DO

- **Report it**
- **Save everything** (URLs, screenshots, logs, transactions)
- **Think carefully**
- **Consider many factors**
- **Don't rush**

</td>
</tr>
</table>

---

</details>

<details>
<summary><img src="assets/readme-polish/section-11.svg" width="26" height="24" alt="" />&nbsp; <strong>Choosing Legal Representation</strong></summary>

## <img src="https://raw.githubusercontent.com/Tarikul-Islam-Anik/Animated-Fluent-Emojis/master/Emojis/Objects/Balance%20Scale.png" alt="Balance Scale" width="25" height="25" />  Choosing Legal Representation

The Kazakhstan case was not chosen at random — you should remember:

> <img src="https://raw.githubusercontent.com/Tarikul-Islam-Anik/Animated-Fluent-Emojis/master/Emojis/Symbols/Warning.png" alt="Warning" width="25" height="25" />  **Choosing lawyers from Russia is a bad idea for international theft cases.**
>
> They can scam you again. It is better if the legal process happens in a country **friendly to yours** — otherwise the funds can simply be returned and then stolen again.

Think carefully. Understand the situation. Do not rush — you must consider many factors.

---

</details>

<details>
<summary><img src="assets/readme-polish/section-12.svg" width="26" height="24" alt="" />&nbsp; <strong>The Truth About &quot;Protected&quot; Scammers</strong></summary>

## <img src="https://raw.githubusercontent.com/Tarikul-Islam-Anik/Telegram-Animated-Emojis/main/Objects/Coffin.webp" alt="Coffin" width="25" height="25" />  The Truth About "Protected" Scammers

<div align="center">

### There are no "government-backed low-level scammers" in Russia.

</div>

- Connections scammers brag about **do not matter internationally**
- If there is strong direct evidence — **they will not show up to protect the scammer**
- At best, scammers know some low-level policeman who once got kickbacks from a stupid fraudster
- But even that cop is dealing with drug cases, not helping cybercriminals

---

</details>

<p align="center"><img src="assets/readme-polish/divider.svg" width="100%" alt="" /></p>

<details>
<summary><img src="assets/readme-polish/section-13.svg" width="26" height="24" alt="" />&nbsp; <strong>Scammers vs Real Cybercriminals</strong></summary>

## <img src="https://raw.githubusercontent.com/Tarikul-Islam-Anik/Telegram-Animated-Emojis/main/Activity/Performing%20Arts.webp" alt="Performing Arts" width="25" height="25" />  Scammers vs Real Cybercriminals

I have never seen or heard of scammers being defended like Locker-level cases.

**Those are different worlds.**

| Low-Level Scammers                              | State-Sponsored Ransomware / APT Operators               |
|-------------------------------------------------|-----------------------------------------------------------|
| Worthless to the country                        | Operate at government or intelligence-service level      |
| Receive no protection                           | Backed by geopolitical interests and classified mandates |
| Easy to identify and prosecute                  | Subject to entirely different legal and political rules  |
| Just opportunistic thieves                      | Not about petty theft — strategic, high-impact missions  |


<details>
<summary><b>🗂️ Why We Publicly Archive Scam Infrastructure</b></summary>

For years scammers never understood why their phishing domains, drainers,
panels and payloads were constantly:

• scanned publicly,  
• archived in the Wayback Machine,  
• indexed in urlscan.io,  
• mirrored, fingerprinted, timestamped,  
• and stored in long-term passive datasets.

They assumed it was for “pretty reports” or community posts.

Here is the real answer.

We spent the last 5 years **passively collecting high-value forensic
evidence** — not for entertainment, not for social media, but so scammers
could finally understand what they never learned:

**Every domain, every redirect, every script, every panel, every update,
every operational mistake becomes a permanent artifact.**

And once it is archived publicly, **you cannot erase it**.

This was never about polished reporting.  
A report can be perfect or messy — the outcome is the same.

There are registrars who follow the law strictly and act immediately.  
And there are others where no “format”, no “style”, no “correct wording”
matters — because the evidence alone is enough.

**We did not collect data for style.  
We collected it so scammers could understand their position —  
your infrastructure has been documented for years,  
and nothing you do now can change that.**
</details>

<div align="center">

### Scammers are worthless to the country.
### Especially when they stand against law enforcement.

</div>

---

</details>

<details>
<summary><img src="assets/readme-polish/section-14.svg" width="26" height="24" alt="" />&nbsp; <strong>Final Words</strong></summary>

## <img src="https://raw.githubusercontent.com/Tarikul-Islam-Anik/Telegram-Animated-Emojis/main/Objects/Laptop.webp" alt="Laptop" width="25" height="25" />  Final Words

So gather evidence. Save everything.

And hopefully the scammer won't have time to waste the stolen money or lose it in a casino.

---
<details>
<summary><b>🔥 Personal Motivation & Interest</b></summary>

<br>

People often try to question my personal interest in this project, as if
proving I have motivation somehow changes their responsibility for the
crimes they committed. It does not.

My interest is not in your personality. I do not care who you are or what
you think you are. My interest is in the cases: the infrastructure, the
techniques, the mistakes, the patterns, the phishing kits, the drainers,
and the operational footprint you leave behind.

As long as you operate in the background, you are just another dataset to
analyze. But if a scammer decides to attack me directly, they become my
interest by their own choice. Crossing that line changes everything — not
because I chase anyone, but because they voluntarily place themselves in
that position.

At that point, all I can say is this: whatever you believe in may help you,
because your actions certainly will not.
</details>

---

<details>
<summary><b>🧨 A Note for Scammers Who Think They Outsmarted the System</b></summary>
Many Russian scammers invented a comforting myth: “if you don’t touch the stolen money for five years, you can legalize it later and walk away clean.” Reality is different. If an investigation is active or you appear in an open case, the clock does not run for you. And your crimes are never “just money theft” — they involve unauthorized access, personal data breaches, fraud, crypto laundering, cross-border transfers, and conspiracy. Each of these separately resets or extends statute limits. The “five-year legend” is nothing more than self-soothing fiction. If you’re already in the pipeline, waiting won’t save you.
</details>

<div align="center">

### <img src="https://raw.githubusercontent.com/Tarikul-Islam-Anik/Telegram-Animated-Emojis/main/Objects/Printer.webp" alt="Printer" width="25" height="25" />  Links

<p align="center">
<a href="https://github.com/phishdestroy/DestroyScammers"><img src="https://img.shields.io/badge/GitHub-DestroyScammers-181717?style=for-the-badge&amp;logo=github" alt="GitHub" /></a>
<a href="https://github.com/phishdestroy/destroylist"><img src="https://img.shields.io/badge/Dataset-DestroyList-FF6B6B?style=for-the-badge&amp;logo=databricks" alt="Dataset" /></a>
</p>

---

**🔥 Exposing scammers. Helping victims. One domain at a time.**


</div>

</details>

<p align="center"><img src="assets/readme-polish/divider.svg" width="100%" alt="" /></p>

## Project resources

[Dashboard](https://phishdestroy.github.io/DestroyScammers/) · [Source data](data/) · [OSINT scripts](scripts/README.md) · [Security reporting](SECURITY.md) · [MIT license](LICENSE)

**Exposing scammers. Helping victims. One domain at a time.**
