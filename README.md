# JCGCCyber Scam Checker

Paste a suspicious text, email or link and get a plain-English answer: what looks wrong, where the link really goes, and what to do next.

**Try it: [jcgccyber.com/scam-check](https://jcgccyber.com/scam-check)**

![The scam checker rating a fake toll text as "Likely a scam" and listing the reasons](docs/screenshot.jpg)

## Why it exists

Most scam advice is written for people who already know what a domain name is. This is for everyone else: parents, grandparents, and anyone staring at a text that might be fake. It explains its reasons instead of only giving a score, and it never says a message is safe.

## What it checks

- **Links.** Finds the real website inside a long address, and spots borrowed company names, look-alike letters, hidden destinations, link shorteners and risky endings.
- **Wording.** Looks for the threat, deadline and demand most scams share, plus common stories: fake tolls, packages, bank alerts, gift cards, job offers, a "family member" with a new number.
- **The sender.** Compares who a message says it's from with the phone number or email it came from.
- **Pictures.** Reads text and QR codes from a screenshot, on the visitor's own device.
- **Spanish.** Knows the most common Spanish scams. Results are in English for now.
- **Website age and reputation.** Only when the visitor taps a button. A small server function asks the public registry how old the site is, and asks Cloudflare's security DNS whether it's a known bad site.

## How it decides

1. `checks.js` is a set of plain rules. Each finding has a weight from 0 (just context) to 5 (decides it alone).
2. The weights add up to one of three results: *Likely a scam*, *Be careful with this one*, or *No common scam signs found*. The last one also says, "That doesn't mean it's safe."
3. Extra evidence can raise a result but never lower it. That covers the three questions, the website lookup, and anything the message says about itself.
4. Long emails are read one passage at a time, and the most worrying passage counts. Sentences that describe a scam, like "if someone asks for gift cards, hang up," are skipped. Adding them to a real scam can soften a result to "Be careful," but it doesn't clear it, and the tests check that.
5. If it recognizes the story, such as a relative in trouble, a gift card request or a fake check, it puts the best first step at the top. Everything else gets general steps.

## Privacy and security choices

- Messages and screenshots never leave the browser. Nothing is saved, and there are no analytics or cookies.
- The lookup sends a website's name, not the message. For a short link, it sends that link.
- The server function only answers this site's own pages, checks every input, limits how often it can be used, sets time limits on outside requests, and keeps no logs.
- It reads where a short link forwards without opening the page behind it, and only for a fixed list of shorteners.
- A strict Content Security Policy blocks outside scripts. Message text is never treated as HTML.

## How well it works

Honest numbers, because a security tool that oversells itself is a risk of its own.

| Test | Result |
|---|---|
| Real reported scam texts it hadn't seen, two samples (version 2.2) | Flagged 66 of 101 and 61 of 92, about two in three |
| 4,827 ordinary texts from a public collection (version 2.6) | 1 wrongly flagged |
| 776 long ordinary emails from a public collection, kept out of the main round of changes (version 2.6) | 8 wrongly called "Likely a scam," down from 61 in version 2.5 |
| 100,000 popular US websites, judged by address alone (version 2.6) | 38 called "Likely a scam," down from 82 |
| 255 made-up scams in this repo | 253 flagged |
| 285 made-up genuine messages in this repo | 284 left alone |

The first row is the one that matters most. Links and phone numbers were hidden in that data, so it measures the wording rules alone, and the samples were labeled by an AI assistant. The made-up messages helped shape the rules, so they show that nothing has broken, not how many real scams it catches. The long emails are from the early 2000s, and a few fixes came after the first look at them, so expect different results on today's mail.

**Known limits**

- It misses new stories and scams with no link and ordinary wording.
- A scam buried in a long email may get "Be careful" instead of "Likely a scam." A Spanish one inside an English email can be missed.
- A real business with a brand-new website gets a warning.
- Some website endings, such as .us and .io, don't publish a site's age.
- The Spanish rules haven't been reviewed by a fluent speaker yet.

## Run it yourself

You need [Node.js](https://nodejs.org) 22 or newer.

```
npm install
npm test
npm run dev
```

`npm test` runs without a network connection and uses made-up answers for the outside services. `npm run dev` starts a local copy with [Wrangler](https://developers.cloudflare.com/workers/wrangler/), Cloudflare's tool.

To put your own copy online, change the name, email and links in `public/`, then run `npx wrangler deploy`. Google's Web Risk list is optional: add a secret named `WEBRISK_KEY`. Never put a key in these files.

## What's here

| Path | What it is |
|---|---|
| `public/checks.js` | The rules. No network and no page code, so they're easy to test. |
| `public/scam-check.js` | The page: results, screenshots, QR codes and recovery steps |
| `src/index.js` | The website lookup, a small Cloudflare function |
| `test/` | Tests, and 568 made-up messages |
| `public/vendor/` | Tesseract.js and jsQR, stored here so nothing loads from other sites |

## How it was built

Built by Jacob Chase with a lot of help from Claude, Anthropic's AI assistant, which wrote much of the code, the rules and the test messages.

## Report a problem

- **It got one wrong?** Use "This looks wrong" under the result, or open an issue. Take out anything private first.
- **Security problem?** Email [jacob@jcgccyber.com](mailto:jacob@jcgccyber.com) instead of opening an issue.

## Credits

- [Tesseract.js](https://github.com/naptha/tesseract.js) and [jsQR](https://github.com/cozmo/jsQR), both under the Apache License 2.0
- Testing used these public collections. None of them is included here.
  - Agarwal et al., "Fishing for Smishing" (IMC 2025), [CC BY 4.0](https://github.com/reportsmishing/smishing-dataset-imc25)
  - Almeida and Hidalgo, SMS Spam Collection, [CC BY 4.0](https://doi.org/10.24432/C5CC84)
  - Apache SpamAssassin's public email collection, packaged by [stdlib](https://github.com/stdlib-js/datasets-spam-assassin)
  - Popular websites from the Chrome UX Report, collected at [zakird/crux-top-lists](https://github.com/zakird/crux-top-lists)

## License

The code is under the [MIT License](LICENSE). The JCGCCyber name, logo and valley artwork are not included in that license. Files in `public/vendor/` keep their own licenses.

This is guidance, not a guarantee, and it isn't affiliated with any company it mentions.
