=== DomainLaurel ===
Contributors: roythompson38
Tags: dmarc, email security, spf, ssl, security
Requires at least: 6.0
Tested up to: 7.2
Requires PHP: 7.4
Stable tag: 1.0.0
License: GPLv2 or later
License URI: https://www.gnu.org/licenses/gpl-2.0.html

Free A–F email-spoofing and domain-security grade for your site in wp-admin, with free weekly monitoring alerts. No card required.

== Description ==

**Can someone send email that looks like it came from your business?** Fake invoices, password resets, "updated bank details" — without DMARC enforcement, receiving mail servers have no instruction to block it, and most business owners never find out until a customer pays the wrong account.

DomainLaurel grades the public records that stop email spoofing, plus the basics attackers and browsers check, and shows the result right in your WordPress dashboard:

* **Email spoofing protection** — DMARC policy (is spoofed mail actually blocked, or only monitored?)
* **SPF** — who is allowed to send mail for your domain, and how strict it is
* **DKIM** — whether your legitimate mail is cryptographically signed
* **SSL certificate** — valid, and how many days until it expires
* **Security headers** — HSTS, clickjacking protection, and friends
* **CAA and MX records** — who can issue certificates for you, and whether mail is configured

You get one clear A–F grade, a score out of 100, and a plain-English list of what passed, what needs attention, and what is wide open.

**Everything in this plugin is free:**

* Free scan of your site's domain, shown in a dashboard widget and on the settings page
* **Free Watch** — free weekly re-scan of one domain, email alert only if your grade drops or a new problem appears, 30 days of grade history. No card, no password; confirm from your email and you're covered.
* A link to the full free scan at [domainlaurel.com](https://domainlaurel.com), where you can also check any other domain free (DMARC, SPF, DKIM, SSL and spoofing checkers included)

**How it works:** DomainLaurel checks public records only. It never asks for your password, never logs into your systems, and cannot change anything on your site. The plugin sends nothing anywhere until an administrator explicitly agrees on the consent screen (see "External services" in the FAQ). Results are cached for 12 hours, so your dashboard stays fast.

**Optional paid plans:** If you want the exact fix for every finding — the copy-paste DNS record, plain-English steps, and verification by re-scan — guided fix-it is included in paid DomainLaurel plans ($29/$59/$99 per month), which also add daily checks and more domains. The Business plan adds dated Compliance Evidence Reports: evidence of your external controls for insurer or auditor questions (evidence only — never a certification or audit). Details at [domainlaurel.com](https://domainlaurel.com). The free scan and Free Watch stay free either way.

DomainLaurel is a service of The R Thompson Group, available nationwide.

== Installation ==

1. Install the plugin from the WordPress.org plugin directory (Plugins > Add New > search "DomainLaurel"), or upload the `domainlaurel` folder to `/wp-content/plugins/`.
2. Activate the plugin through the Plugins screen in WordPress.
3. Open your dashboard or Settings > DomainLaurel. Read the short disclosure and tick the consent box to run your first free scan — nothing is sent to the DomainLaurel service before you agree.
4. Optional: sign up for Free Watch on the settings page for free weekly monitoring alerts, and click the confirmation link in your email.

== Frequently Asked Questions ==

= Is it really free? =

Yes. The scan, the dashboard grade, and Free Watch weekly monitoring are free, with no card required. Paid plans exist for people who want the exact guided fixes, daily checks, more domains, or Compliance Evidence Reports — but nothing in this plugin requires paying.

= What does the grade check? =

DMARC (email spoofing enforcement), SPF, DKIM signing, SSL certificate health and expiry, browser security headers, server version exposure, CAA records, and MX records — all from public records, the same things receiving mail servers and browsers see.

= External services: what data is sent, where, and when? =

This plugin connects to the **DomainLaurel service at domainlaurel.com**, operated by The R Thompson Group, to run scans and Free Watch monitoring. Service, terms and privacy information: https://domainlaurel.com

* **Nothing is sent on activation.** The first call happens only after an administrator reads the disclosure in wp-admin and ticks an explicit consent checkbox.
* **Free scan:** sends only your domain name to `https://domainlaurel.com/scan/api/scan`. The service checks that domain's public DNS records, SSL certificate and HTTP headers, and returns the grade. Results are cached in WordPress for 12 hours.
* **Free Watch signup:** sends the email address and domain you enter to `https://domainlaurel.com/scan/api/watch`. The service emails a confirmation link (double opt-in); weekly monitoring and grade-drop alerts only start after you click it. Every alert email includes an unsubscribe link.
* No other data is sent. There is no tracking, no analytics, and no advertising. The plugin never sends your WordPress username, password, site content, or visitor data.
* You can withdraw consent at any time on Settings > DomainLaurel, which stops all calls to the service.

= Does DomainLaurel change anything on my site or domain? =

No. It reads public records only. Fixes are guided: paid plans give you the exact record to paste into your own DNS, and verify it by re-scan. We never log into your systems and never ask for your passwords.

= My email domain is different from my website domain. Can I scan that? =

Yes. On Settings > DomainLaurel, set "Domain to scan" to your email domain. Free Watch can watch any one domain you enter.

= Why does my grade say DKIM is missing when I use Google Workspace / Microsoft 365? =

The scan checks common DKIM selector names. If your provider uses a custom selector, DKIM may be working even though the scan cannot see it. The full free scan and checkers at domainlaurel.com explain how to confirm.

= How often is my domain re-checked? =

The dashboard grade refreshes at most every 12 hours (or when you click "Re-scan now"). Free Watch re-scans weekly and emails you only if something gets worse. Daily checks are in paid plans.

= How do I stop Free Watch emails? =

Click the unsubscribe link in any Free Watch email. Deactivating or deleting this plugin does not cancel Free Watch, because the subscription lives on the DomainLaurel service, not in WordPress.

= What happens when I delete the plugin? =

Plugin settings (including your consent record) and cached scan results are removed from your WordPress database. Nothing else is left behind.

== Screenshots ==

1. Dashboard widget showing your site's free A–F grade and the problems that need attention.
2. Settings page with the full check-by-check report.
3. Free Watch signup for free weekly monitoring alerts.
4. The consent screen shown before anything is sent to the DomainLaurel service.

== Changelog ==

= 1.0.0 =
* Initial release: free A–F email-spoofing and domain-security grade in the wp-admin dashboard and settings page, Free Watch weekly monitoring signup, explicit consent before any external service call, 12-hour result caching.
