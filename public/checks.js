/* JCGCCyber scam checker: the rule engine, version 2.6.

   Pure functions. No network, no page code. Runs in a browser or in Node, so the
   same file can move to a server function later.

   ScamChecks.analyze(text, { from, qr, sites }) -> { version, verdict, score, findings, links, advice, thin, phoneOnly, foreign, spanish, cut }
     from      optional: the phone number or email it came from
     qr        optional: what the QR codes in a picture say, as a list of strings
     sites     optional: answers from the link lookup, as a list. They can only raise a result.
   ScamChecks.context(verdict, { first, wants, rush }) -> { verdict, findings } from the three questions. It can only raise.
     verdict   "scam" | "suspicious" | "clear". "clear" means no rule fired, never "safe".
     findings  [{ weight, level, title, detail }], strongest first
               weight 0 = context, 1 = weak hint, 2 = warning, 3 = serious, 4-5 = decides it alone
     links     [{ raw, host, reg, kind, parts, via, hidden, odd, risk }], riskiest first
     advice    { id, steps, keep } for a story it recognizes, first step first, or null. keep = don't suggest deleting it.
     thin, phoneOnly, foreign, cut   reasons the result is worth less than it looks

   Everything passed in was written by a stranger. It is only ever read as data. */
(function (root) {
  "use strict";

  const VERSION = "2.6";
  const MAX_TEXT = 40000, MAX_LINKS = 60;
  const set = s => new Set(s.trim().split(/\s+/));
  const under = (host, d) => host === d || host.endsWith("." + d);

  /* ---------- Lists ---------- */

  const SHORT = set(`bit.ly bitly.com tinyurl.com t.co goo.gl ow.ly is.gd buff.ly rebrand.ly cutt.ly rb.gy shorturl.at
    t.ly tiny.cc tiny.one s.id qrco.de lnkd.in bl.ink soo.gd v.gd shorter.me urlz.fr surl.li snip.ly short.io kutt.it
    n9.cl u.to clck.ru dlvr.it trib.al adf.ly share.google search.app`);

  // Anyone can put a page on these for free, as name.host.
  const HOSTED = [...set(`github.io gitlab.io pages.dev workers.dev web.app firebaseapp.com vercel.app netlify.app weebly.com
    wixsite.com blogspot.com wordpress.com glitch.me herokuapp.com onrender.com square.site godaddysites.com r2.dev webflow.io
    framer.app framer.website carrd.co ngrok-free.app ngrok.io trycloudflare.com replit.app surge.sh`)];

  // A trusted company's address, but the content belongs to whoever made it. [host, path, weight, title, detail, own]
  // own: the company really does send these itself, so the address still counts as theirs.
  const OPEN = [
    ["docs.google.com", /^\/forms/, 1, "A Google Form anyone can make", "Real companies don't collect passwords, card numbers or Social Security numbers in one."],
    ["forms.gle", null, 1, "A Google Form anyone can make", "Real companies don't collect passwords, card numbers or Social Security numbers in one."],
    ["docs.google.com", null, 1, "A file someone shared on Google", "Google stores it, but any person can put one there. Open it only if you were expecting it."],
    ["drive.google.com", null, 1, "A file someone shared on Google", "Google stores it, but any person can put one there. Open it only if you were expecting it."],
    ["sites.google.com", null, 1, "A page someone built on Google Sites", "It isn't Google's own page. Anyone with a Google account can make one."],
    ["googleapis.com", null, 2, "A page stored on Google's servers", "It isn't Google's own site. Anyone can rent storage there."],
    ["googleusercontent.com", null, 2, "A page stored on Google's servers", "It isn't Google's own site. Anyone can rent storage there."],
    ["amazonaws.com", null, 2, "A page stored on Amazon's servers", "It isn't Amazon's own site. Anyone can rent storage there."],
    ["cloudfront.net", null, 2, "A page stored on Amazon's servers", "It isn't Amazon's own site. Anyone can rent storage there."],
    ["core.windows.net", null, 2, "A page stored on Microsoft's servers", "It isn't Microsoft's own site. Anyone can rent storage there."],
    ["azurewebsites.net", null, 2, "A page stored on Microsoft's servers", "It isn't Microsoft's own site. Anyone can rent storage there."],
    ["forms.office.com", null, 1, "A Microsoft form anyone can make", "Real companies don't collect passwords, card numbers or Social Security numbers in one."],
    ["sharepoint.com", null, 1, "A file someone shared through Microsoft", "Microsoft stores it, but it belongs to whoever sent it. Open it only if you were expecting it."],
    ["onedrive.live.com", null, 1, "A file someone shared through Microsoft", "Microsoft stores it, but it belongs to whoever sent it. Open it only if you were expecting it."],
    ["1drv.ms", null, 1, "A file someone shared through Microsoft", "Microsoft stores it, but it belongs to whoever sent it. Open it only if you were expecting it."],
    ["dropbox.com", /^\/(s|scl|l|sh|t)\//, 1, "A file someone shared on Dropbox", "Open it only if you were expecting it."],
    ["photos.app.goo.gl", null, 1, "A photo album someone shared on Google", "Open it only if you know who sent it."],
    ["paypal.com", /^\/invoice\//i, 1, "A PayPal invoice anyone can send", "Scammers send real PayPal invoices for things you never bought. Don't call a number in the note. Decline it in the PayPal app.", 1],
    ["docusign.net", null, 1, "A document sent through DocuSign", "DocuSign is real, but anyone can send from it. Sign only if you were expecting it.", 1],
    ["paypal.me", null, 1, "Sends money to a person", "This pays whoever owns the link, not a company. It can be hard to get back."],
    ["paypal.com", /^\/paypalme\//i, 1, "Sends money to a person", "This pays whoever owns the link, not a company. It can be hard to get back."],
    ["cash.app", /^\/\$/, 1, "Sends money to a person", "This pays whoever owns the link, not a company. It can be hard to get back."],
    ["venmo.com", /^\/(u|code)\b/, 1, "Sends money to a person", "This pays whoever owns the link, not a company. It can be hard to get back."],
    ["wa.me", null, 1, "Opens a private chat", "It starts a WhatsApp conversation with whoever sent it."],
    ["t.me", null, 1, "Opens a private chat", "It starts a Telegram conversation with whoever sent it."],
  ];

  // Services companies rent a page on. The company's name in front is normal here.
  const RENTED = { "myworkdayjobs.com": "Workday", "icims.com": "iCIMS", "greenhouse.io": "Greenhouse", "lever.co": "Lever", "taleo.net": "Taleo",
    "smartrecruiters.com": "SmartRecruiters", "governmentjobs.com": "GovernmentJobs", "zendesk.com": "Zendesk", "force.com": "Salesforce",
    "site.com": "Salesforce", "custhelp.com": "Oracle", "qualtrics.com": "Qualtrics", "surveymonkey.com": "SurveyMonkey", "eventbrite.com": "Eventbrite" };
  const COMMUNITY = set("fandom.com stackexchange.com wikipedia.org reddit.com");

  const TRACKERS = [...set(`list-manage.com sendgrid.net hubspotlinks.com hubspotemail.net rs6.net constantcontact.com exct.net exacttarget.com
    cmail19.com cmail20.com createsend.com klaviyomail.com klclick.com mjt.lu mandrillapp.com mktomail.com pardot.com customeriomail.com
    sparkpostmail.com beehiiv.com`)];

  /* Phishing reports per 10,000 registered names, May 2025 to April 2026. For scale, .com is 54.
     Source: Cybercrime Information Center, "Phishing Activity in Top-level Domains". Refresh yearly. */
  const TLD_RATE = { xin: 5910, win: 1641, icu: 1607, garden: 1568, cfd: 1387, pro: 1200, help: 1058, mom: 997, rest: 981, mobi: 845, qpon: 820,
    live: 740, ink: 718, best: 707, lat: 664, cyou: 662, top: 596, wang: 541, life: 526, homes: 523, vip: 501, click: 493, sbs: 464, bond: 363,
    cc: 319, shop: 202, info: 190, online: 143, xyz: 118 };
  const CHEAP_TLD = set("tk ml ga cf gq pw ws buzz monster quest lol loan cam link site store fun space website world support zip mov");
  const PLAIN_TLD = set(`com net org gov edu mil us biz co io me app dev ai uk ca au nz de fr es it nl eu ru cn in jp kr br mx ch se no pl
    ly gd gl gle ms gg to tv be be int tech cloud email today center services agency company group team systems network digital news finance credit
    bank insurance health care law tax media social page one run work works zone solutions software blog art design jobs careers`);
  // Endings that are also everyday words. Without other signs, "home.live" is a missing space, not a link.
  const WORD_TLD = set(`live life help best rest win pro mom ink top click link online shop store site fun space world support today center team
    news care work works run one page zone group company bank credit tax law art design blog social media jobs me it in is to us be no garden homes email
    health finance cloud network digital services systems`);
  const FILE_TLD = set("zip mov");

  const CC_SECOND = set("com co net org gov gob gouv edu ac ne or go govt mil nom sch");
  const ODD_SUFFIX = set(`me.uk ltd.uk plc.uk nhs.uk police.uk id.au asn.au co.com us.com uk.com eu.com gb.net uk.net za.com ru.com sa.com
    br.com cn.com de.com jpn.com se.net in.net us.org com.de com.se`);
  const STATES = set(`al ak az ar ca co ct de fl ga hi id il in ia ks ky la me md ma mi mn ms mo mt ne nv nh nj nm ny nc nd oh ok or pa ri sc sd
    tn tx ut vt va wa wv wi wy dc pr`);

  /* Names scammers borrow: [label, tokens, real addresses, how it is written in a message].
     A * marks a token that is also an ordinary word or a few letters, so it only counts next to a lure word:
     "chase-verify" is flagged, "purchase" and "amazonwatch" are not. */
  const BRANDS = [
    ["USPS", "usps uspost", "usps.com uspsdelivers.com", /\b(?:USPS|U\.?S\.? Postal(?: Service)?|United States Postal Service)\b/i, "strict"],
    ["UPS", "ups*", "ups.com upsemail.com theupsstore.com upsers.com jobs-ups.com", /\bUPS\b/],
    ["FedEx", "fedex", "fedex.com"],
    ["DHL", "dhl*", "dhl.com dhl.de", /\bDHL\b/],
    ["Amazon", "amazon* amzn", "amazon.com amzn.to amzn.com a.co aboutamazon.com primevideo.com audible.com", null, "world"],
    ["PayPal", "paypal", "paypal.com paypalobjects.com paypal-community.com"],
    ["Venmo", "venmo", "venmo.com"],
    ["Zelle", "zelle* zellepay", "zelle.com zellepay.com", /\bZelle\b/],
    ["Cash App", "cashapp", "cash.app squareup.com", /\bCash ?App\b/i],
    ["Apple", "apple* icloud* appleid", "apple.com apple.co icloud.com itunes.com me.com", /\b(?:Apple|iCloud)\b/],
    ["Microsoft", "microsoft office365 microsoft365 onedrive* sharepoint* outlook*", `microsoft.com live.com office.com office365.com outlook.com
      hotmail.com microsoftonline.com microsoft365.com onedrive.com azure.com windows.com xbox.com bing.com msn.com skype.com aka.ms
      microsoft.us microsoftonline.us office365.us powerapps.us`],
    ["Google", "google gmail", "google.com gmail.com googlemail.com youtube.com youtu.be withgoogle.com googleblog.com google.org android.com g.co maps.app.goo.gl", null, "world"],
    ["Facebook", "facebook meta*", "facebook.com fb.com fb.me facebookmail.com messenger.com meta.com", /\b(?:Facebook|FB)\b/i],
    ["Instagram", "instagram", "instagram.com ig.me"],
    ["WhatsApp", "whatsapp", "whatsapp.com whatsapp.net"],
    ["Netflix", "netflix", "netflix.com netflix.shop"],
    ["Walmart", "walmart", "walmart.com walmart.org walmartconnect.com w-mt.co"],
    ["Costco", "costco", "costco.com costcotravel.com costcobusinessdelivery.com"],
    ["Target", "target*", "target.com", /\bTarget\b/],
    ["Best Buy", "bestbuy geeksquad", "bestbuy.com geeksquad.com", /\b(?:Best Buy|Geek Squad)\b/i],
    ["eBay", "ebay*", "ebay.com ebayinc.com", /\beBay\b/i, "world"],
    ["Chase", "chase* jpmorgan", "chase.com jpmorganchase.com jpmorgan.com", /\bC(?:hase|HASE)\b/],
    ["Wells Fargo", "wellsfargo wfargo", "wellsfargo.com wellsfargoadvisors.com", /\bW(?:ells)?[ .]{0,2}Fargo\b/i],
    ["Bank of America", "bankofamerica bofa*", "bankofamerica.com bofa.com ml.com", /\b(?:Bank of America|BofA|BoA)\b/],
    ["Capital One", "capitalone", "capitalone.com capitaloneshopping.com capitalonetravel.com"],
    ["Citi", "citi* citibank", "citi.com citibank.com citicards.com citibankonline.com", /\bCiti(?:bank)?\b/],
    ["U.S. Bank", "usbank*", "usbank.com", /\bU\.?S\.? ?Bank\b/],
    ["American Express", "americanexpress amex*", "americanexpress.com aexp.com amexgiftcard.com", /\b(?:American Express|Amex)\b/i],
    ["Discover", "discover* discovercard", "discover.com discovercard.com", /\bDiscover (?:Card|Bank)\b/],
    ["MAPS Credit Union", "mapscu mapscreditunion", "mapscu.com", /\bMaps (?:Credit Union|CU)\b/i],
    ["OnPoint Credit Union", "onpointcu onpointcreditunion", "onpointcu.com", /\bOnPoint\b/],
    ["Coinbase", "coinbase", "coinbase.com"],
    ["MetaMask", "metamask", "metamask.io"],
    ["DocuSign", "docusign", "docusign.com docusign.net"],
    ["Adobe", "adobe* adobesign", "adobe.com adobesign.com", /\bAdobe\b/],
    ["Intuit", "intuit* quickbooks turbotax", "intuit.com quickbooks.com turbotax.com", /\b(?:Intuit|QuickBooks|TurboTax)\b/],
    ["Norton", "norton*", "norton.com", /\bN(?:orton|ORTON)\b/],
    ["McAfee", "mcafee", "mcafee.com"],
    ["Verizon", "verizon", "verizon.com verizonwireless.com vzw.com"],
    ["Xfinity", "xfinity comcast", "xfinity.com comcast.com comcast.net"],
    ["T-Mobile", "tmobile*", "t-mobile.com tmobile.com t-mo.co metrobyt-mobile.com"],
    ["AT&T", "att* attwireless", "att.com att.net", /\bAT&T\b/],
    ["Steam", "steamcommunity steampowered", "steamcommunity.com steampowered.com", /\bSteam\b/],
    ["Discord", "discord* discordapp", "discord.com discord.gg discord.gift discordapp.com", /\bDiscord\b/],
    ["Roblox", "roblox", "roblox.com"],
    ["Portland General Electric", "portlandgeneral pge*", "portlandgeneral.com", /\b(?:PGE|Portland General(?: Electric)?)\b/],
    ["Pacific Power", "pacificpower", "pacificpower.net", /\bPacific Power\b/],
    ["NW Natural", "nwnatural", "nwnatural.com", /\bNW Natural\b/i],
    ["the IRS", "irs*", "irs.gov", /\b(?:IRS|Internal Revenue(?: Service)?)\b/],
    ["Social Security", "socialsecurity ssa*", "ssa.gov", /\bSocial Security Administration\b/i],
    ["Medicare", "medicare*", "medicare.gov", /\bMedicare\b/i],
    ["the DMV", "dmv* oregondmv", "oregondmv.com", /\b(?:DMV|ODOT|Department of (?:Motor )?Vehicles|Department of Transportation)\b/],
    ["USAA", "usaa", "usaa.com", /\bUSAA\b/i],
    ["Navy Federal", "navyfederal navyfed", "navyfederal.org", /\bNavy ?Fed(?:eral)?\b/i],
    ["PNC", "pncbank pnc*", "pnc.com pncbank.com", /\bPNC\b/],
    ["TD Bank", "tdbank", "td.com tdbank.com", /\bTD Bank\b/i],
    ["Truist", "truist", "truist.com"],
    ["Regions Bank", "regionsbank regions*", "regions.com", /\bRegions Bank\b|^\W*regions(?=\s*:)/i],
    ["Chime", "chime* chimebank", "chime.com", /\bChime\b(?= ?(?:bank|:|account|card|alert|member))/],
    ["Charles Schwab", "schwab", "schwab.com", /\b(?:Charles )?Schwab\b/],
    ["Fidelity", "fidelity*", "fidelity.com fidelityrewards.com", /\bFidelity\b(?= ?(?:investments|:|account|alert))/],
    ["Robinhood", "robinhood", "robinhood.com", /\bRobinhood\b/],
    ["Columbia Bank", "columbiabank umpquabank", "columbiabank.com umpquabank.com", /\b(?:Columbia|Umpqua) Bank\b/i],
    ["Kraken", "kraken*", "kraken.com", /\bKraken\b/],
    ["Binance", "binance", "binance.com binance.us"],
    ["Ledger", "ledgerwallet ledger*", "ledger.com", /\bLedger\b(?= ?(?:wallet|live|security|support|:))/],
    ["Trust Wallet", "trustwallet", "trustwallet.com", /\bTrust ?Wallet\b/i],
    ["Airbnb", "airbnb", "airbnb.com abnb.me"],
    ["Booking.com", "bookingcom booking*", "booking.com", /\bBooking\.com\b/i],
    ["Home Depot", "homedepot", "homedepot.com"],
    ["Lowe's", "lowes*", "lowes.com low.es", /\bLowe'?s\b/],
    ["Kohl's", "kohls", "kohls.com", /\bKohl'?s\b/i],
    ["Samsung", "samsung", "samsung.com"],
    ["Disney+", "disneyplus disney*", "disneyplus.com disney.com go.com disneyland.com disneyworld.com shopdisney.com disneystore.com disneygiftcard.com", /\bDisney(?: ?\+| ?Plus)/i],
    ["Hulu", "hulu*", "hulu.com", /\bHulu\b/],
    ["Spotify", "spotify", "spotify.com spoti.fi spotify.link"],
    ["Uber", "uber* ubereats", "uber.com ubereats.com", /\bUber\b/],
    ["DoorDash", "doordash", "doordash.com drd.sh"],
    ["Klarna", "klarna", "klarna.com"],
    ["LinkedIn", "linkedin", "linkedin.com"],
    ["TikTok", "tiktok", "tiktok.com"],
    ["Snapchat", "snapchat", "snapchat.com"],
    ["Ticketmaster", "ticketmaster", "ticketmaster.com livenation.com"],
    ["Starlink", "starlink", "starlink.com"],
    ["Zoom", "zoom*", "zoom.us zoom.com zoomgov.com", /\bZoom\b(?=:| (?:account|support|security|invite|invitation)\b)/],
    ["Dropbox", "dropbox", "dropbox.com dropboxmail.com"],
    ["GEICO", "geico", "geico.com"],
    ["State Farm", "statefarm", "statefarm.com"],
    ["Progressive", "progressive*", "progressive.com", /\bProgressive\b(?=:| (?:insurance|claims?|policy)\b)/],
    ["Ring", "ring*", "ring.com", /\bRing\b(?=:| (?:doorbell|camera|account|alert|protect)\b)/],
    ["Temu", "temu*", "temu.com", /\bTemu\b/i],
    ["SHEIN", "shein*", "shein.com", /\bShein\b/i],
    ["Etsy", "etsy*", "etsy.com etsy.me", /\bEtsy\b/i],
    ["StubHub", "stubhub", "stubhub.com"],
    ["ChatGPT", "chatgpt openai", "openai.com chatgpt.com", /\b(?:ChatGPT|OpenAI)\b/i],
    ["Experian", "experian", "experian.com"],
    ["Equifax", "equifax", "equifax.com"],
    ["TransUnion", "transunion", "transunion.com"],
    ["Salem Electric", "salemelectric", "salemelectric.com salem.coop"],
    ["Salem Health", "salemhealth", "salemhealth.org"],
    ["the Oregon Health Plan", "oregonhealthplan ohp*", "oregon.gov", /\b(?:Oregon Health Plan|OHP)\b/],
    ["Oregon State Credit Union", "oregonstatecu osucu", "oregonstatecu.com", /\bOregon State (?:Credit Union|CU)\b/i],
    ["Unitus Credit Union", "unitusccu", "unitusccu.com", /\bUnitus\b/i],
    ["SELCO Credit Union", "selcocu selco*", "selco.org", /\bSELCO\b/],
    ["First Tech", "firsttechfed", "firsttechfed.com", /\bFirst Tech(?:nology)? (?:Federal|Credit)/i],
    ["E-ZPass", "ezpass* ezdrive* ezdrivema*", "e-zpassiag.com e-zpassny.com ezpassnh.com ezdrivema.com tollsbymailny.com", /\bE-?Z ?-?Pass\b/i, "states"],
  ].map(([label, tokens, domains, say, area]) => ({
    label, area, domains: domains.trim().split(/\s+/),
    tokens: tokens.split(" ").map(t => ({ t: t.replace("*", ""), word: t.endsWith("*"), c: canon(t.replace("*", "")) })),
    say: say || new RegExp("\\b" + label.replace(/[.\s]/g, m => (m === "." ? "\\." : "\\s?")) + "\\b", "i"),
  }));

  // Words scammers bolt onto a borrowed name.
  const LURE = set(`account accounts alert alerts app appeal auth bank banking bill billing billpay card cards care case center claim claims client com
    confirm confirmation connect contact customer dashboard delivery deliver department dept desk disconnect dispute doc docs document documents
    express expired fee fees final find fix form fraud free gift giftcard help helpdesk hold home hotline id info inc informed invoice key limit line live llc locate lock locked login logon mail manage member membership
    message mobile my net nitro notice notification notifications notify now office official online order orders org gov package packages parcel pass
    password pay payment payments penalty portal post postal prime promo protect protection rebate recover recovery redelivery refund refunds renew
    renewal reschedule reset resolution resolve restore review reward rewards safe safety schedule secure secured security server service services ship
    shipment shipping sign signin signon sms statement status store stop support survey suspend suspended system tax team tech the ticket tickets
    toll tolls top track tracker tracking transfer txt unlock update updates us usa user users valid validate validation verify verified
    verification violation wallet web webmail winner your
    loyal loyalty dividend settlement survey feedback expedite
    actualizar ayuda banco bloqueo cliente clientes cuenta entrega pago pagos paquete peaje seguro seguridad soporte verificar verifica`);
  // Real companies use these in side sites (walmartconnect.com), so on their own they count for less.
  const MILD_LURE = set("app bank banking card cards center com connect express home inc info key line llc mail mobile my net now office online org prime server store system team tech the us usa web");
  // The smaller set that means something even with no company name next to it.
  const STRONG_LURE = ["verif", "secure", "login", "signin", "account", "update", "unlock", "wallet", "billing", "refund", "redeliver", "suspend",
    "confirm", "restore", "payment", "recover", "validat", "joboffer"];
  const SHORT_LURE = set("pay toll tolls ticket fine claim reward prize alert auth reset fee fees");

  // Real names one letter from a brand.
  const NOT_TYPOS = set("applied finance klara goggle goggles goole inuit amazing amazons cloud clouds mobile mobiles automobile cosco costo paypay epass express bank");

  // Real organizations whose addresses only look borrowed or faked: ZoomCare clinics, America's Boating Club, Net-Chef and so on.
  const NAMESAKES = set("zoomcare.com usps.org metadesk.com net-chef.com net-results.com us-joy.com gov-easy.com gov-dooray.com");
  // Microsoft's sign-in protection for workplaces opens other sites through these: outlook.office.com.mcas.ms
  const WORK_GATE = ["mcas.ms", "mcas-gov.us", "mcas-gov.ms"];

  /* ---------- Spelling tricks ---------- */

  // Letters from other alphabets that look like ours. Written as codes so an editor can't quietly swap them.
  function glyphs() {
    const pairs = "a:0430,03b1,0251 b:0432,044c c:0441,03f2 d:0501 e:0435,0451,03b5 g:0261 h:043d,04bb i:0456,0457,03b9,0131 j:0458 k:043a,03ba " +
      "l:04cf,0142 m:043c n:0578,03b7 o:043e,03bf,0585,00f8 p:0440,03c1 q:051b s:0455 t:0442,03c4 u:0446,03c5 v:03bd,0475 w:051d,03c9 x:0445,03c7 y:0443,04af";
    const out = {};
    for (const p of pairs.split(" ")) { const [to, codes] = p.split(":"); for (const c of codes.split(",")) out[String.fromCharCode(parseInt(c, 16))] = to; }
    return out;
  }
  // canon() runs while the lists above are being built, so its tables live on the function.
  function canon(s) {
    canon.g = canon.g || glyphs();
    canon.n = canon.n || { "0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t", "8": "b" };
    let out = "";
    for (const ch of s.toLowerCase().normalize("NFKD")) if (!/[\u0300-\u036f]/.test(ch)) out += canon.g[ch] || canon.n[ch] || ch;
    return out.replace(/i/g, "l").replace(/rn/g, "m").replace(/vv/g, "w");
  }

  // "xn--pple-43d" back to what it stands for (RFC 3492). Links copied from an email often arrive in this form.
  function unpuny(label) {
    if (!label.startsWith("xn--")) return label;
    const s = label.slice(4), cut = s.lastIndexOf("-"), out = cut > 0 ? [...s.slice(0, cut)] : [];
    let n = 128, i = 0, bias = 72, at = cut > 0 ? cut + 1 : 0;
    while (at < s.length) {
      const old = i;
      for (let w = 1, k = 36; ; k += 36) {
        const c = s.charCodeAt(at++), d = c >= 97 && c <= 122 ? c - 97 : c >= 48 && c <= 57 ? c - 22 : -1;
        if (d < 0) return label;
        i += d * w;
        const t = k <= bias ? 1 : k >= bias + 26 ? 26 : k - bias;
        if (d < t) break;
        w *= 36 - t;
      }
      const size = out.length + 1;
      let delta = Math.floor((i - old) / (old ? 2 : 700)), k = 0;
      delta += Math.floor(delta / size);
      for (; delta > 455; k += 36) delta = Math.floor(delta / 35);
      bias = k + Math.floor(36 * delta / (delta + 38));
      n += Math.floor(i / size); i %= size;
      if (n > 0x10ffff) return label;
      out.splice(i++, 0, String.fromCodePoint(n));
    }
    return out.join("");
  }

  // Edit distance where swapped neighbours count once ("paypla").
  function distance(a, b) {
    const d = Array.from({ length: a.length + 1 }, (_, i) => [i]);
    for (let j = 0; j <= b.length; j++) d[0][j] = j;
    for (let i = 1; i <= a.length; i++) for (let j = 1; j <= b.length; j++) {
      d[i][j] = Math.min(d[i - 1][j] + 1, d[i][j - 1] + 1, d[i - 1][j - 1] + (a[i - 1] === b[j - 1] ? 0 : 1));
      if (i > 1 && j > 1 && a[i - 1] === b[j - 2] && a[i - 2] === b[j - 1]) d[i][j] = Math.min(d[i][j], d[i - 2][j - 2] + 1);
    }
    return d[a.length][b.length];
  }

  // Is s nothing but lure words, digits and hyphens? 0 = no, 1 = only mild ones (or empty), 2 = yes: "packagetracking", "-secure2".
  function lures(s) {
    const best = [1];
    for (let i = 1; i <= s.length; i++) {
      best[i] = 0;
      for (let j = Math.max(0, i - 14); j < i && best[i] < 2; j++) if (best[j]) {
        const bit = s.slice(j, i), now = LURE.has(bit) ? (MILD_LURE.has(bit) ? 1 : 2) : /^[\d-]+$/.test(bit) ? 1 : 0;
        if (now) best[i] = Math.max(best[i], best[j], now);
      }
    }
    return best[s.length];
  }

  /* ---------- Reading an address ---------- */

  // The part of a hostname someone had to register: "usps.com" in "tools.usps.com".
  function registrable(host) {
    const p = host.split(".");
    if (p.length <= 2 || /^[\d.]+$/.test(host) || host.startsWith("[")) return host;
    const hosted = HOSTED.find(h => host.endsWith("." + h));
    if (hosted) return p.slice(-(hosted.split(".").length + 1)).join(".");
    const [b, a] = [p[p.length - 1], p[p.length - 2]];
    let suffix = 1;
    if (b === "us" && STATES.has(a)) suffix = /^(k12|cc|lib)$/.test(p[p.length - 3]) ? 3 : 2;
    else if ((b.length === 2 && b !== "us" && CC_SECOND.has(a)) || ODD_SUFFIX.has(a + "." + b)) suffix = 2;
    return p.slice(-(suffix + 1)).join(".");
  }

  const isGov = h => /\.(gov|mil|fed\.us)$/.test(h) || /(^|\.)state\.[a-z]{2}\.us$/.test(h) || /(^|\.)gov\.(?:ab|bc|mb|nb|nl|ns|nt|nu|on|pe|sk|yk)\.ca$/.test(h);
  const openHost = u => OPEN.find(([h, path]) => under(u.hostname, h) && (!path || path.test(u.pathname)));
  const brandOf = host => BRANDS.find(b => b.domains.some(d => under(host, d)) || b.tokens.some(k => host.split(".").pop() === k.t));

  const parse = s => { try { return new URL(s); } catch { return null; } };
  const web = u => u && /^https?:$/.test(u.protocol) ? u : null;
  const undo = s => { try { return decodeURIComponent(s); } catch { return s; } };

  // Links that only pass you along. Returns the real target and who is in between.
  function unwrap(u) {
    const h = u.hostname, q = n => web(parse(u.searchParams.get(n) || ""));
    let m;
    if (h.endsWith(".safelinks.protection.outlook.com")) return { to: q("url"), via: "Microsoft's link scanner", guard: true };
    if (h === "urldefense.proofpoint.com") return { to: web(parse(undo((u.searchParams.get("u") || "").replace(/-/g, "%").replace(/_/g, "/")))), via: "Proofpoint's link scanner", guard: true };
    if (/^urldefense\.(com|us)$/.test(h) && (m = /\/v3\/__(.+?)__;/.exec(u.href))) return { to: web(parse(undo(m[1]).replace(/^(https?:)\/+/, "$1//"))), via: "Proofpoint's link scanner", guard: true };
    if (h === "linkprotect.cudasvc.com") return { to: q("a"), via: "Barracuda's link scanner", guard: true };
    const gate = WORK_GATE.find(x => h.endsWith("." + x)), inside = gate && h.slice(0, -gate.length - 1);
    if (inside && inside.includes(".")) return { to: web(parse("https://" + inside + u.pathname + u.search)), via: "Microsoft's workplace protection", guard: true };
    if (h.endsWith(".awstrack.me") && (m = /\/L\d\/([^/]+)/.exec(u.pathname))) return { to: web(parse(undo(m[1]))), via: "an email service", guard: true };
    if (/^(www\.)?google\.[a-z.]+$/.test(h) && u.pathname === "/url") return { to: q("q") || q("url"), via: "Google" };
    if (/^(www\.)?google\.[a-z.]+$/.test(h) && (m = /^\/amp\/s\/(.+)/.exec(u.pathname))) return { to: web(parse("https://" + m[1])), via: "Google" };
    if (/^lm?\.(facebook|instagram)\.com$/.test(h)) return { to: q("u"), via: "Facebook" };
    if (/^(www\.)?youtube\.com$/.test(h) && u.pathname === "/redirect") return { to: q("q"), via: "YouTube" };
    return null;
  }

  /* ---------- Judging one address ---------- */

  // Is this address borrowing a known name? Returns "official", "brand" or "".
  function borrowed(host, reg, shownHost, add) {
    const labels = host.split("."), tld = labels[labels.length - 1];
    const name = reg.split(".")[0];
    const shownName = (() => { const s = shownHost.split("."); return s[s.length - reg.split(".").length] || name; })();
    const front = shownHost.split(".").slice(0, -reg.split(".").length);           // labels before the registered part
    const flat = shownName.replace(/-/g, ""), pieces = shownName.split("-").filter(Boolean);
    const cflat = canon(flat), even = cflat.length === flat.length ? flat : cflat;
    const cheap = TLD_RATE[tld] || CHEAP_TLD.has(tld) || LURE.has(tld) && tld !== "com" && tld !== "org" && tld !== "net";

    if (NAMESAKES.has(reg)) return "";
    for (const b of BRANDS) for (const { t, word, c } of b.tokens) {
      const real = `The site is really ${reg}. ${b.label.replace(/^the /, "The ")} uses ${b.domains[0]}.`;
      const uses = `Uses the name ${b.label.replace(/^the /, "")}, but isn't theirs`;

      // paypal.xx and friends: the bare name on a different ending.
      if (shownName === t) {
        const abroad = tld.length === 2 && !TLD_RATE[tld] && !CHEAP_TLD.has(tld);
        if (b.area === "world" && abroad && !/^(co|cm|om)$/.test(tld)) { add(0, "good", `${b.label}'s address in another country`, `${reg} is one of ${b.label}'s regional sites. The message around it can still be fake.`); return "official"; }
        if (HOSTED.some(h => under(host, h))) { add(2, "warn", `Can't confirm this belongs to ${b.label}`, `It's a free page called "${t}". ${b.label} uses ${b.domains[0]}.`); return "brand"; }
        if (abroad) { add(/^(co|cm|om)$/.test(tld) ? 3 : 2, "warn", `Could not confirm this ${b.label} address`, `It may be a regional site or a copy. The main address is ${b.domains[0]}.`); return "brand"; }
        if (!word) { add(4, "bad", uses, real); return "brand"; }
        if (cheap) { add(3, "warn", uses, real); return "brand"; }
        continue;
      }
      // Same look, different characters: paypa1, rnicrosoft, paypaI, a Cyrillic "apple".
      const cat = cflat.indexOf(c);
      if (cat >= 0 && !flat.includes(t) && t.length > 3 && (!word && (c.length > 5 || /\d|[^\x00-\x7f]/.test(flat)) || lures(even.slice(0, cat)) && lures(even.slice(cat + c.length)) || pieces.some(q => q !== t && canon(q) === c) && pieces.every(q => canon(q) === c || lures(q)))) {
        add(5, "bad", `Look-alike spelling of ${b.label}`, `Characters were swapped so the address reads like ${b.domains[0]}. That is done on purpose.`);
        return "brand";
      }

      // The name with something bolted on: uspspackagetracking, chase-verify, wells-fargo-login.
      const at = flat.indexOf(t);
      if (at >= 0) {
        const before = flat.slice(0, at), after = flat.slice(at + t.length), split = pieces.includes(t) || pieces.some((_, i) => pieces.slice(i, i + 3).some((_, k) => pieces.slice(i, i + k + 1).join("") === t));
        if (b.area === "states" && !before && STATES.has(after) && /^(com|org)$/.test(tld)) { add(1, "warn", "Could be a state's E-ZPass site", "Several states run their own. Reach it from your state's .gov page instead of this link."); return "brand"; }
        const both = lures(before) && lures(after) ? Math.max(lures(before), lures(after)) : 0;
        const beside = split ? Math.max(0, ...pieces.filter(p => !t.includes(p)).map(lures)) : 0, pull = Math.max(both, beside);
        if (pull) { add(pull > 1 || cheap ? 4 : 3, "bad", uses, real); return "brand"; }
        if (word && split && cheap || !word && (split || cheap || b.area === "strict")) { add(3, "bad", uses, real); return "brand"; }
        if (!word) { add(1, "warn", `Has the name ${b.label} in it`, `It may be a fan or news site. ${b.label} uses ${b.domains[0]}.`); return "brand"; }
      }
      // The name as a decoy in front: paypal.com.evil.net, usps.evil.com.
      const f = front.findIndex(l => l.replace(/-/g, "") === t || canon(l) === c && l !== t && !word);
      if (f >= 0 && !COMMUNITY.has(reg) && !RENTED[reg]) {
        const next = [...front, ...reg.split(".")][f + 1] || "";
        if (/^(com|net|org|gov|us)(-|$)/.test(next)) { add(4, "bad", uses, real); return "brand"; }
        if (!word) { add(3, "bad", uses, real); return "brand"; }
        if (cheap || lureCount(name) > 0) { add(3, "bad", uses, real); return "brand"; }
      }
      // One letter off, in the registered name only. "cloud" and "mobile" are words, not typos.
      if (!word && t.length > 5 || word && /^(amazon|intuit|usbank|outlook)$/.test(t)) {
        // "nsbank" and "jdbank" are other banks. A typo of "usbank" keeps the letters in front.
        const bank = /^(..)bank$/.exec(t), same = s => !bank || s.startsWith(bank[1]) || s.startsWith(bank[1][1] + bank[1][0]);
        const near = s => !NOT_TYPOS.has(s) && same(s) && Math.abs(s.length - t.length) <= 1 && s !== t && distance(s, t) === 1;
        if ([flat, ...pieces].some(near)) { add(4, "bad", `One letter off from ${b.label}`, `${reg} is a near-miss of ${b.domains[0]}.`); return "brand"; }
      } else if (word && t.length > 4) {
        const swapped = x => x !== t && x.length === t.length && distance(x, t) === 1 && [...x].sort().join("") === [...t].sort().join("");
        if (pieces.some(swapped) && (pieces.length > 1 || cheap)) { add(4, "bad", `Letters swapped in ${b.label}`, `${reg} is a near-miss of ${b.domains[0]}.`); return "brand"; }
      }
    }
    return "";
  }

  function lureCount(name) {
    const hits = new Set();
    for (const w of STRONG_LURE) if (name.includes(w)) hits.add(w);
    for (const p of name.split("-")) if (SHORT_LURE.has(p)) hits.add(p);
    return hits.size;
  }

  // Rules for an address, shared by links and email senders.
  function judgeHost(u, shownHost, add, isEmail) {
    const host = u.hostname, reg = registrable(host), tld = host.split(".").pop();
    const spoof = isEmail ? "Sender addresses can be faked, so this doesn't prove who sent it." : "The message around it can still be fake.";
    if (isGov(host)) { add(0, "good", "A government address", `Only government bodies can register ${reg}. ${spoof}`); return { kind: "official", reg, gov: true }; }

    if (SHORT.has(host.replace(/^www\./, ""))) { add(2, "warn", "Shortened link", `${reg} hides where you will end up. You can't judge it until it opens.`); return { kind: "short", reg }; }

    const b = brandOf(host), open = !isEmail && openHost(u);
    if (open) { add(open[2], "warn", open[3], open[4]); return { kind: "open", reg: host, brand: open[5] ? b : undefined }; }

    if (b) { add(0, "good", `A real ${b.label.replace(/^the /, "")} address`, `${reg} belongs to ${b.label}. ${spoof}`); return { kind: "official", reg, brand: b }; }

    if (RENTED[reg]) { add(0, "info", `Runs on ${RENTED[reg]}`, `Many companies use this service, and so can anyone who pays. Check that the company's own site links here.`); return { kind: "rented", reg }; }

    const odd = /[^\x00-\x7f]/.test(shownHost) || host.includes("xn--"), accents = odd && !/[^\p{Script=Latin}\P{L}]/u.test(shownHost);
    const kind = borrowed(host, reg, shownHost, add);
    if (kind === "official") return { kind, reg };
    if (odd && accents) add(1, "warn", "Has accented letters in it", `Accents can hide a look-alike. The address is really ${reg}.`);
    else if (odd) add(3, "bad", "Contains letters from another alphabet", `They can pass for English letters. The address is really ${reg}.`);

    // Made to look like it ends sooner than it does.
    const p = host.split("."), regAt = p.length - reg.split(".").length;
    const front = p.slice(0, Math.max(0, regAt)).filter(l => l !== "www"), dash = /^(com|net|org|gov|us)-(.*)/.exec(p[regAt] || "");
    // "usps.com-track.top" is a trick. "www.net-a-porter.com" is just a name with a dash.
    const trick = dash && !NAMESAKES.has(reg) && (front.length || dash[1] === "gov");
    if (trick) add(4, "bad", "Fakes its ending", `The dash gives it away. This opens ${reg}, not the address in front of it.`);
    else if (tld !== "edu" && p.slice(0, regAt).some((l, i) => i > 0 && /^(com|net|org|gov)$/.test(l))) add(4, "bad", "The real address is at the end", `Everything before ${reg} is decoration.`);
    else if (regAt > 0 && p[0] !== "www" && tld !== "com" && /^com(?![aeioumpbf]|cast|data)[a-z]{3,}/.test(p[regAt])) add(3, "bad", "Fakes its ending", `It's laid out to read like a .com. This opens ${reg}.`);

    const rate = TLD_RATE[tld];
    if (rate >= 350) add(2, "warn", `Ends in .${tld}`, rate > 5000 ? `More than half of all .${tld} website names were reported for phishing from May 2025 to April 2026. For .com it was 1 in 186. Source: Cybercrime Information Center.` : `About 1 in ${Math.round(10000 / rate)} .${tld} website names was reported for phishing from May 2025 to April 2026. For .com it was 1 in 186. Source: Cybercrime Information Center.`);
    else if (rate || CHEAP_TLD.has(tld)) add(1, "warn", `Ends in .${tld}`, "It's cheap to register, so scams use it more than most. Plenty of honest sites use it too.");

    const name = reg.split(".")[0], pulls = lureCount(name), free = HOSTED.some(h => under(host, h));
    if (free) add(pulls ? 2 : 1, "warn", "Built on a free page host", "Anyone can publish a page here without proving who they are.");
    if (pulls && kind !== "brand") add(pulls > 1 || rate || CHEAP_TLD.has(tld) ? 2 : 1, "warn", "Worded to sound official", "Words like secure, login or verify in a web address are there to win your trust.");
    if (!odd && (name.match(/-/g) || []).length >= 3) add(1, "warn", "Lots of hyphens", "Stitched-together names are common in throwaway scam sites.");
    if (regAt >= 4) add(1, "warn", "Long chain of names in front", `Only the end counts: ${reg}.`);
    return { kind: kind || "unknown", reg };
  }

  function checkLink({ raw, bare, label }, depth = 0) {
    const findings = [], add = (weight, level, title, detail) => findings.push({ weight, level, title, detail });
    if (/^(javascript|data):/i.test(raw)) {
      add(5, "bad", "Not a normal web link", "It runs code in your browser instead of opening a website.");
      return { raw, host: "", reg: "", kind: "unknown", parts: ["", raw.slice(0, 60), ""], findings };
    }
    const u = web(parse(bare ? "https://" + raw : raw));
    if (!u || !u.hostname) return null;
    u.hostname = u.hostname.replace(/\.$/, "");

    // Follow links that only pass you along, and judge where they end up.
    const pass = depth < 4 && unwrap(u);
    if (pass && pass.to) {
      const inner = checkLink({ raw: pass.to.href, bare: false, label }, depth + 1);
      if (inner) {
        if (!pass.guard) inner.findings.push({ weight: 1, level: "warn", title: `Passes through ${pass.via} first`, detail: `It looks like a ${pass.via} link, but it opens ${inner.host || "something else"}.` });
        return { ...inner, raw, via: pass.via };
      }
    }

    const host = u.hostname;
    const typed = (raw.replace(/^https?:\/\//i, "").split(/[/?#\\]/)[0].split("@").pop() || host).replace(/:\d+$/, "").replace(/\.$/, "").toLowerCase();
    const shownHost = /[^\x00-\x7f]/.test(typed) ? typed : host.split(".").map(unpuny).join(".");
    const isIP = /^\d{1,3}(\.\d{1,3}){3}$/.test(host) || host.startsWith("[");
    let info = { kind: "unknown", reg: host };
    if (u.username) add(5, "bad", "Hides its real destination", `Everything before the @ is decoration. This link opens ${host}.`);
    if (isIP) add(4, "bad", "Uses a bare number instead of a name", `Real companies send you to a named site, not ${host}.`);
    else info = judgeHost(u, shownHost, add);
    const { kind, reg } = info, trusted = kind === "official";

    if (u.port && !trusted) add(2, "warn", "Unusual port number", `It connects on port ${u.port}, which public websites rarely use.`);
    if (!bare && u.protocol === "http:") add(1, "warn", "Not encrypted", "It uses http, so anything you type could be read on the way.");
    const path = undo(u.pathname).toLowerCase();
    if (/\.(exe|msi|scr|bat|cmd|ps1|vbs|jar|apk|dmg|pkg|iso|img|lnk|hta)$/.test(path)) add(trusted ? 1 : 3, trusted ? "warn" : "bad", "Downloads a program", "Opening it could install software on your device.");
    else if (/\.(zip|rar|7z)$/.test(path) && !trusted) add(2, "warn", "Downloads a compressed file", "Zipped files are often used to slip past email filters.");

    if (kind === "unknown") {
      // A borrowed name after the slash: random-site.net/paypal/login, ca.mnvtl.life/dmv
      const seg = path.split(/[/_.]/).filter(Boolean);
      const b = BRANDS.find(x => x.tokens.some(k => seg.includes(k.t)));
      if (b && (seg.some(s => /^(log-?in|sign-?in|verify|verification|update|secure|account|billing|track|tracking|pay|payment|webscr)$/.test(s)) || TLD_RATE[host.split(".").pop()] || /^(the DMV|the IRS|USPS|E-ZPass)$/.test(b.label)))
        add(2, "warn", `Mentions ${b.label.replace(/^the /, "")} after the slash`, `Anyone can type a name there. The site is ${reg}. ${b.label.replace(/^the /, "The ")} uses ${b.domains[0]}.`);
      for (const v of u.searchParams.values()) {
        const to = /^https?:\/\//i.test(v) && web(parse(v));
        if (!to || registrable(to.hostname) === reg) continue;
        const inner = depth < 4 && checkLink({ raw: to.href, bare: false }, depth + 1);
        const worst = inner ? Math.max(0, ...inner.findings.map(f => f.weight)) : 0;
        add(Math.max(1, worst), worst > 2 ? "bad" : "warn", "Can pass you to another site", `After opening, it can forward you to ${to.hostname}.`);
        break;
      }
    }

    // The words you see name one site, and the link opens another.
    if (label) {
      const seen = web(parse(/^https?:/i.test(label) ? label : "https://" + label));
      const seenBrand = seen && brandOf(seen.hostname);
      if (seen && registrable(seen.hostname) !== registrable(host) && !(seenBrand && seenBrand === info.brand)) {
        if (TRACKERS.some(t => under(host, t))) add(seenBrand ? 2 : 1, "warn", "Goes through an email tracking service", `It shows ${seen.hostname}, but ${reg} decides where you land.`);
        else add(4, "bad", "Shows one address and opens another", `It displays ${seen.hostname} but opens ${reg}.`);
      }
    }

    const pre = (u.username ? undo(u.username) + (u.password ? ":" + undo(u.password) : "") + "@" : "") + host.slice(0, host.length - reg.length);
    const post = (u.port ? ":" + u.port : "") + (u.pathname === "/" && !u.search && !u.hash ? "" : u.pathname + u.search + u.hash);
    return { raw, host, reg, kind, brand: info.brand, gov: info.gov, parts: [pre, reg, post], hidden: kind === "short",
      odd: host.includes("xn--") ? shownHost : "", findings };
  }

  /* ---------- Finding addresses in a message ---------- */

  const refang = s => s.replace(/\bhxxp/gi, "http").replace(/\[\.\]|\(\.\)|\[dot\]/gi, ".").replace(/\[:\]/g, ":");
  const tidy = s => { s = s.replace(/[.,;:!?'"\u201d\u2019\]}>]+$/, ""); return s.endsWith(")") && !s.includes("(") ? tidy(s.slice(0, -1)) : s; };
  const ADDRESS = /^(?:https?:\/\/)?(?:[\w-]{1,63}\.){1,8}[a-z]{2,24}(?:[/:?#]\S*)?$/i;

  function extract(text) {
    let t = refang(text);
    const links = [], emails = [], seen = new Set();
    const add = link => {
      link.raw = tidy(link.raw);
      const m = /^(https?:\/\/)?([^/?#]*)(.*)$/i.exec(link.raw), key = m[2].toLowerCase() + m[3].replace(/\/$/, "");
      if (link.raw && !seen.has(key)) { seen.add(key); links.push(link); }
    };
    // "www.bank.com <https://other.site>" and "[www.bank.com](https://other.site)": what you see, then where it goes.
    t = t.replace(/(\S{1,200}?)\]?\s{0,2}[<(](https?:\/\/[^\s<>()]{1,2000})[>)]/gi, (m, label, url) => {
      label = tidy(label.replace(/^[[(<]+/, ""));
      const isAddress = ADDRESS.test(label);
      add({ raw: url, bare: false, label: isAddress ? label : "" });
      return isAddress ? " " : " " + label + " ";
    });
    t = t.replace(/\b(?:https?:\/\/|javascript:|data:text\/)[^\s<>"]{1,2000}/gi, m => { add({ raw: m, bare: false }); return " "; });
    t = t.replace(/[\w.+-]{1,64}@((?:[\w-]{1,63}\.){1,8}[a-z]{2,24})(\/\S*)?/gi, (m, host, path, at, src) => {
      const lead = src.slice(Math.max(0, at - 30), at);
      if (path) add({ raw: m, bare: true });
      else if (!/(?:^|\W)(?:to|cc|bcc|for|sent to|e-?mail(?: address)?(?: is)?|account|user(?: ?name)?|signed in as|hi|hello|dear)\W{0,4}$/i.test(lead)) emails.push({ raw: tidy(m), host: host.toLowerCase() });
      return " ";
    });
    const whole = t.trim();
    t.replace(/(^|[^\p{L}\p{N}-])((?:[\p{L}\p{N}](?:[\p{L}\p{N}-]{0,61}[\p{L}\p{N}])?\.){1,8}([a-z]{2,24})(?![\p{L}\p{N}-])(?::\d{1,5})?(?:\/[^\s<>"]{0,2000})?)/giu, (all, pre, m, tld, from) => {
      const at = from + pre.length;
      const low = tld.toLowerCase(), sure = m.includes("/") || /^www\./i.test(m) || m === whole;
      if (!sure) {
        if (FILE_TLD.has(low)) return "";
        if (!PLAIN_TLD.has(low) && !TLD_RATE[low] && !CHEAP_TLD.has(low)) return "";
        if (/^[A-Z]/.test(tld) && m !== m.toUpperCase()) return "";                                       // "home.Live": a missing space
        const plain = /^[\p{L}]+\.[a-z]+$/iu.test(m);
        if (WORD_TLD.has(low) && plain && !BRANDS.some(b => b.tokens.some(k => m.toLowerCase().includes(k.t) && k.t.length > 3)) &&
          !/(?:\b(?:visit|at|to|on|site|website|link|click|see|via)|:)\s*$/i.test(t.slice(Math.max(0, at - 12), at))) return "";
      }
      add({ raw: m, bare: true });
      return "";
    });
    return { links, emails };
  }

  /* ---------- Reading the wording ---------- */

  const INVISIBLE = /[\u00ad\u180e\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff]/g;

  // One plain spelling for the rules: no hidden characters, fancy fonts or borrowed letters.
  function plainText(text) {
    canon("");
    return text.replace(INVISIBLE, "").normalize("NFKC").replace(/[\u2018\u2019\u02bc]/g, "'").replace(/[\u201c\u201d]/g, '"').replace(/[\u2013\u2014]/g, "-")
      .replace(/\S+/g, w => /[a-z]/i.test(w) && /[\u0370-\u052f]/.test(w) ? [...w].map(c => canon.g[c.toLowerCase()] || c).join("") : w);
  }

  const NO = /\b(?:never|not|no one|nobody|won'?t|don'?t|doesn'?t|didn'?t|cannot|can'?t|without|no (?:real|legitimate|bank|company))\b/i;
  // "We will never ask you to send it" is a warning. "Don't worry, just send it" is a request. Only the nearest clause counts.
  const denied = before => NO.test(before.replace(/\bif\b[^,.;]{0,80},/gi, "; ").split(/[;:]|,\s*(?=(?:just|please|simply|you|we|now|go|click|but|and)\b)|\b(?:but|just|simply|please|then|until|unless|before)\b/i).pop());
  const asks = (sents, re) => sents.some(s => [...s.matchAll(new RegExp(re.source, "gi"))].some(m => !denied(s.slice(0, m.index))));

  const PHONE = /(?:^|\D)(?:\+?1[\s.-]?)?\(?[2-9]\d{2}\)?[\s.-]?\d{3}[\s.-]?\d{4}(?!\d)/;
  const has = (t, ...res) => res.every(r => r.test(t));
  const PARENT = /\b(?:mom|mum|mommy|dad|daddy|grandma|grandpa|nana|papa|mama)\b/i;
  const GIFT = "(?:gift ?cards?|(?:google play|steam|apple|itunes|amazon|target|walmart|visa|razer|sephora|ebay|nike) (?:gift )?cards?|vanilla (?:visa|cards?))";

  /* A long email gives every rule thousands of words to trip over: "transfer" at the top and "million" at the bottom.
     So anything past LONG is read in overlapping passages, and the most worrying one counts. A real scam makes its
     pitch in one place, however much is written around it. */
  const LONG = 1200, PASSAGE = 800, LETTER = 2500;
  // "If someone asks for gift cards, it's a scam. Hang up." is advice about scams, the kind credit unions and schools send.
  const WARNS = [/\b(?:scam(?:s|mers?|ming)?|fraudsters?|phish\w+|impost[eo]rs?|impersonat\w+|con artists?|fake (?:texts?|calls?|e-?mails?|messages?|delivery|toll|invoices?|checks?))\b/i,
    /\b(?:if (?:someone|somebody|anyone|a (?:caller|stranger|buyer))|(?:a|an|the) (?:caller|stranger|buyer|seller|man|woman|person|criminal|thief) (?:says?|said|claims?|claimed|sends?|sent|asks?|asked|wants?|wanted|offers?|offered|calls?|called|texts?|texted|tells?|told|poses?|posing)|(?:someone|somebody) (?:says|calls|called|texting|claiming|pretending)|pretend(?:s|ing)? to be|callers who|(?:do|did|are|were) they|(?:he|she|they) (?:wanted|asked|told|claimed|said|tried)|reported losing)\b/i,
    /\b(?:hang up|hung up|delete (?:it|them|the (?:text|message|e-?mail))|report (?:it|them|these|suspicious)|ignore (?:it|them)|(?:is|was)(?:n'?t| not) (?:us|from (?:us|him|her|me))|that'?s not us|look (?:it|them) up yourself|tell a grown-?up|talk to someone you trust|check any contractor'?s)\b/i];
  const teaches = t => WARNS.filter(re => re.test(t)).length > 1;
  // Only the sentences that describe a scam are skipped. Adding "beware of scammers" to a real one changes nothing.
  const unwarned = raw => raw.replace(/([.!?])\s+/g, "$1\n").split(/\n+/).filter(x => !WARNS.some(re => re.test(x))).join("\n");
  const sentences = t => t.replace(/([.!?])\s+/g, "$1\n").split(/\n+/).map(x => x.replace(/\s+/g, " ").trim()).filter(Boolean);
  const wording = raw => plainText(refang(raw).replace(/\bhttps?:\/\/[^\s<>"]+/gi, " "));
  function passages(raw) {
    const bits = raw.replace(/([.!?])\s+/g, "$1\n").split(/\n+/).filter(x => x.trim()), size = bits.map(x => x.replace(/https?:\/\/\S+/gi, "").length + 1), out = [];
    for (let from = 0; from < bits.length;) {
      let to = from, n = 0;
      while (to < bits.length && (n < PASSAGE || to === from)) n += size[to++];
      out.push(bits.slice(from, to).join("\n"));
      if (to >= bits.length) break;
      let half = n / 2;
      const start = from;
      while (from < to - 1 && half > 0) half -= size[from++];
      if (from === start) from++;
    }
    return out;
  }

  /* Each rule: [title, level, detail, test]. test(t, s, raw) returns the weight, or 0 for no match.
     t = the whole message on one line, s = its sentences, raw = as pasted.
     SOFT rules are hooks that only matter if the link is fake, so a genuine link turns them down. */
  const SOFT = set("private hook threat cost rush prize refund problem");

  // The parts most scams are built from, whatever the story: something to lose, a clock, and a demand.
  const LOSS = new RegExp([
    "\\b(?:will|to|may|is|being|gets?) (?:\\w+ )?be(?:ing)? (?:\\w+ ){0,2}(?:cancel\\w*|remov\\w+|delet\\w+|delay\\w*|suspend\\w*|terminat\\w+|disconnect\\w*|block\\w*|lock\\w*|disabl\\w+|forfeit\\w*|restricted|discontinued|revoked)",
    "\\b(?:account|listing|case|profile|wallet|claim|membership|benefits)\\b.{0,40}\\bbe(?:ing)? (?:\\w+ )?(?:closed|shut down|charged|reported)",
    "\\b(?:to )?avoid(?:ing)? (?:\\w+ ){0,3}(?:cancel\\w*|remov\\w+|delet\\w+|delay\\w*|suspen\\w+|terminat\\w+|disconnect\\w*|clos\\w+|loss|losing|penalt\\w+|fees?|charges?|collections?|arrest|interruption|fines?|legal)",
    "\\bor (?:it |you |your \\w+ |we )?(?:will |may |must )?(?:be |face |lose |goes? |pay )(?:\\w+ ){0,3}(?:delet\\w+|remov\\w+|cancel\\w*|penalt\\w+|fines?|collections?|delay\\w*|suspend\\w*|access|coverage|service)",
    "\\b(?:about to|expires?|expiring|closes?|ends) (?:expire|soon|today|tonight|in \\d+)", "\\bavoid (?:a |being )?bann?(?:ed)?\\b", "\\bhas expired\\b", "\\blos(?:e|ing) (?:your |access|coverage|service)", "\\bto keep (?:it|your|using|access)",
  ].join("|"), "i");
  const CLOCK = /\b(?:now|today|tonight|immediately|soon|asap|within (?:the next )?\d+|in \d+ ?(?:h|hrs?|hours?|minutes?|mins?|days?)\b|\d+ ?h(?:rs?|ours?)?\b|before (?:\d|mon|tues?|wed\w*|thu\w*|fri\w*|sat\w*|sun\w*|midnight|noon|it closes)|by (?:end of|tomorrow|midnight|noon|\d)|final (?:warning|notice|reminder)|last chance|on receipt|overdue)\b/i;
  const DEMAND = /\b(?:pay|verify|confirm|validate|scan|order now|update your|submit|redeem|secure it|secure your|unlock|appeal|press 1|send (?:the|your|a|us|\$)|click|renew now|act now|contact (?:this|the|our|an) (?:admin|agent|officer|manager|support))\b/i;

  // Signs of the "help me move millions" letter. Any three together settle it, however long the letter is.
  const FORTUNE = [/\b(?:business proposal|foreign partner|mutual(?:ly)? benefi\w+)\b/i, /\bnext of kin\b|\bbeneficiary\b|\binherit\w*/i, /\b(?:deceased|(?:the|my|our|his) late \w+|late (?:husband|father|wife|brother|uncle|client|president|general|chief|dr|mr|engr?)|(?:died|killed|assassinat\w+|murder\w+))\b/i,
    /\bbarrister\b|\b(?:attorney|solicitor|prince|princess|chairman|director|widow|son|daughter|manager) (?:of|to|at)\b|\bmy name is\b|\bi am (?:mr|mrs|dr|miss|barrister|the|a|an)\b/i, /\b(?:confiden\w+|secre(?:t|cy)|discre\w+|utmost|strictly)\b/i,
    /\b\d{1,2} ?(?:%|percent)|\bpercentage\b/i, /\b(?:foreign(?:er)?|overseas|abroad|out of (?:the|this|my) country)\b/i, /\b(?:security company|trunk|consignment|diplomat\w*|vault|deposit(?:ed)? (?:the|this|a|with|in))\b/i,
    /\b(?:solicit\w* (?:for )?your|your (?:honest |kind |urgent |full |maximum )*(?:assistance|cooperation|co-operation|partnership|consent)|assist (?:me|us)|help (?:me|us) (?:to )?(?:claim|move|transfer|invest))\b/i, /\b(?:(?:your|an?|foreign|private|personal) (?:bank )?account|telephone and fax|phone and fax)\b/i];

  // The same idea for webcam blackmail, which usually runs to a page or more.
  const BLACKMAIL = [/\b(?:webcam|your camera|recorded (?:you|a|several|the)|footage|split.?screen)\b/i, /\b(?:adult|porn\w*|explicit|intimate|masturbat\w*|nudes?) ?(?:web ?sites?|sites?|videos?|content|photos?|pages?)?\b/i, /\b(?:bitcoins?|btc|crypto\w*|litecoin|wallet)\b/i,
    /\b(?:malware|trojan|spyware|my software|gained access|full access|hacked|infected|keylogger|keyboard)\b/i, /\b(?:all (?:of )?your|your) (?:\w+ )?(?:contacts|friends|relatives|family|co-?workers|colleagues)\b/i, /\b(?:\d+ (?:hours|days)|i (?:will )?(?:get|have|receive) a (?:notice|notification|pixel))\b/i,
    /\b(?:go to|contact|tell|call) the police\b|\bdelete (?:everything|the (?:video|files|recording)|all)\b/i];

  const RULES = [
    /* What it asks for, whatever the story around it. */
    ["Act now or lose something", "warn", "A loss, a deadline and a quick fix is the shape most scams take. Check it another way before you do anything.", (t, s, raw) => {
      const lost = s.filter(x => LOSS.test(x) && /\b(?:you|your|final|account|listing)\b/i.test(x));
      if (!lost.length) return 0;
      const yours = lost.some(x => /\b(?:accounts?|benefits|services?|listing|licen[cs]e|coverage|membership|cards?|profile|registration|warranty)\b/i.test(x));
      const call = PHONE.test(t) && (yours ? /\b(?:call|dial|phone)\b/i : /\b(?:call|dial|phone)\b.{0,50}\b(?:now|today|immediately|to (?:avoid|verify|keep|pay|confirm|secure|claim|prevent|stop|resolve|renew|restore))\b/i).test(t);
      if (!DEMAND.test(t) && !call) return 0;
      if (/\b(?:appointment|reservation|(?:your|next) visit|table for|class|pick ?up)\b/i.test(t) && !/\$|\b(?:card|pay|fee|verify|click|link)\b|https?:/i.test(raw)) return 0;
      return CLOCK.test(t) ? 3 : 2;
    }, "threat"],
    ["Tells you to move money to keep it safe", "bad", "No bank, company or agency ever asks for this. It's always a scam.", t =>
      /\b(?:zelle|send|transfer|wire)\b.{0,40}\bto yourself\b|\bmove (?:your|the|all) (?:\w+ )?(?:money|funds|savings|crypto|assets|coins|balance)\b|\b(?:safe|secure|protected|new) (?:wallet|locker)\b|\btransfer (?:your|the) (?:funds|savings|money)\b.{0,40}\b(?:safe|secure|protect\w*)\b|\b(?:convert|withdraw|cash out|empty|turn)\b.{0,30}\b(?:your|all|the)\b.{0,20}\b(?:savings|money|funds|cash|401k|retirement|accounts?)\b.{0,80}\b(?:gold|bitcoin|crypto|courier|agent|atm|kiosk|safekeeping)\b|\b(?:agent|courier|officer|driver)\b.{0,50}\b(?:collect|pick(?:ing)? (?:it|them|up))\b.{0,60}\b(?:cash|gold|money|savings|safekeeping|card)\b/i.test(t) && !/\b(?:doordash|uber|lyft|grubhub|instacart)\b/i.test(t) ? 5 : 0],
    ["Pay a fee first to get something", "bad", "Real grants, prizes and jobs don't charge you to release them.", t =>
      (/\b(?:processing|up-?front|activation|release|handling|application|registration|clearance|insurance|courier|advance|transfer|training) (?:fee|payment|deposit|charge|cost)\b/i.test(t) || /\bfee (?:to|before|in)\b/i.test(t) || /\b(?:tax(?:es)?|fees?|deposit|insurance)\b.{0,40}\b(?:first|up ?front|in advance|to (?:unlock|release|withdraw|claim|receive|activate))\b/i.test(t)) &&
      /\b(?:grant|loan|funds?|prize|winnings|inheritance|crypto|recover\w*|approved|hired|job|box|million|release|payout|refund\w*|withdraw\w*|scholarship|timeshare|buyer|closing)\b/i.test(t) && /\b(?:pay|send|fee|wire\w*|needs?)\b/i.test(t) ? 4 : 0],
    ["Can't meet you, but needs money", "bad", "Being far away explains why you can't check. Don't send money to someone you haven't met.", t =>
      /\b(?:out of the country|overseas|abroad|(?:i'?m|am|currently|been) deployed|offshore|oil rig|on a ship|mission(?:ary)? (?:work|trip)|peacekeeping|mail (?:you )?the keys)\b/i.test(t) && /\b(?:send|need|wire|transfer|pay|mail)\b/i.test(t) && /\$\s?\d|\b(?:money|deposit|rent|fee|wire|zelle|venmo|gift card|steam card|bitcoin|bank card)\b/i.test(t) ? 4 : 0],
    ["A fortune from a stranger", "bad", "There is no money. The next message asks for a fee or your bank details.", t =>
      /\b(?:consignment|next of kin|trunk box|beneficiary|unclaimed estate|inheritance|\d+(?:\.\d+)? ?(?:million|billion)|\d{1,3}(?:,\d{3}){2,})\b/i.test(t) && /\b(?:reply|contact|full name|your country|assist\w*|transfer|confidential|percent|share|released?|payment|fund)\b/i.test(t) && /\b(?:dear|you|your)\b/i.test(t) && /\b(?:move|transfer|released?|claim|reply with|your (?:full )?name|bank|share)\b/i.test(t)
        ? (FORTUNE.filter(re => re.test(t)).length > 2 ? 5 : 4) : /\b(?:funds?|money|us ?\$|dollars|gold|sum of)\b/i.test(t) && FORTUNE.filter(re => re.test(t)).length > 3 ? 5 : 0],
    ["Offers to recover lost money", "bad", "People who lost money get targeted twice. Nobody can reverse a crypto or wire transfer for a fee.", t =>
      /\b(?:recover|get back|retrieve|trace)\b.{0,50}\b(?:crypto\w*|funds|money|bitcoin|losses|lost|stolen|scammed)\b/i.test(t) && /\b(?:agent|expert|hacker|certified|specialist|up-?front|contact|service|fee|guarantee\w*)\b/i.test(t) ? 4 : 0],
    ["Fake payment on hold", "bad", "Payment apps don't hold your money until you send some back. Check your balance in the app itself.", t =>
      /\b(?:pending|on hold|held|released?)\b.{0,60}\b(?:until|once|after) you (?:ship|send|provide|upload)\b.{0,60}\btracking\b/i.test(t) ? 4 : /\b(?:zelle|venmo|cash ?app|paypal|payment)\b/i.test(t) && /\b(?:pending|on hold|upgrad\w+|business account|limit)\b/i.test(t) && /\b(?:send|refund|return)\b.{0,40}\b(?:\$\s?\d+|extra|additional|more|it back|them|buyer)\b/i.test(t) ? 4 : 0],
    ["Payment that's hard to get back", "warn", "Friends-and-family, Zelle and wire payments have no buyer protection. Pay through the site or by card, or see it in person first.", t =>
      /\bfriends (?:&|and) family\b|\b(?:zelle|venmo|cash ?app|wire|crypto) only\b|\bpay (?:me )?directly\b|\b(?:outside(?: of)?|instead of|off|not through) (?:the )?(?:platform|app|site|website|airbnb|vrbo|ebay|marketplace)\b|\bbook (?:it )?direct(?:ly)? with me\b|\bfirst (?:one |person )?to (?:send|pay)\b|\b(?:after|once) (?:you|u) (?:zelle|venmo|cash ?app)\b|\b(?:zelle|venmo|cash ?app)\b.{0,60}\bno refunds?\b|\b(?:deposit|first month|rent|balance|payment)\b.{0,30}\b(?:by|via|through) (?:wire|zelle|bitcoin|cash ?app)\b/i.test(t)
      && /\b(?:tickets?|passes|offers|hold|deposit|dates|unit|apartment|house|rent|resale|booking|item|first month|puppy|vehicle|listing|others?)\b/i.test(t) ? 3 : 0],
    ["Asks for money through a payment app", "warn", "Fine between people who know each other. If you don't know them, it's hard to get the money back once it's sent.", t =>
      /\b(?:send|pay)\b.{0,30}\$\s?\d+.{0,40}\b(?:cash ?app|zelle|venmo)\b|\b(?:cash ?app|zelle|venmo) me\b/i.test(t) ? 1 : 0],
    ["Someone in trouble asks for money", "warn", "Call them on a number you already have before you send anything, even if it sounds like them.", t =>
      /\b(?:nephew|niece|cousin|uncle|aunt|grandson|granddaughter|brother|sister|it'?s me|your friend|old friend)\b/i.test(t) && /\b(?:lost my|stuck|stranded|stolen|robbed|emergency|can'?t (?:call|talk)|broke down|in trouble)\b/i.test(t) && /\$\s?\d|\b(?:cash ?app|zelle|venmo|money|pay you back|lend|loan|gift card)\b/i.test(t)
      || /\b(?:lost my|stuck|stranded|stolen|robbed|frozen|locked out|hospital|broke down)\b/i.test(t) && /\b(?:lend|loan|spot|cover|send|borrow|wire)\b.{0,20}\$\s?\d/i.test(t) ? 3 : 0],
    ["A stranger getting close fast", "warn", "Romance scams start with warmth and move to a private chat app. Slow down and never send money.", t =>
      /\b(?:saw|found|came across|liked?|loved?) your (?:profile|photos?|pictures?|comments?|posts?|smile)\b/i.test(t) && /\b(?:connection|lonely|widow\w*|army|navy|marine|military|surgeon|engineer|hangouts|whatsapp|telegram|get to know you|beautiful|god-?fearing)\b/i.test(t) ? 3 : 0],
    ["Boss asking for a payment in a hurry", "bad", "Confirm out loud, in person or on a number you already have. This is how businesses lose the most money.", t =>
      /\b(?:process|handle|make|send|approve|initiate|push through|take care of)\b.{0,30}\b(?:payment|wire|transfer|ach|invoice)\b/i.test(t) && /\b(?:new vendor|vendor|supplier|today|urgent\w*|asap|right now|end of day)\b/i.test(t) && /\b(?:in (?:a|the) meeting|are you (?:available|there|at your desk|in the office)|your availability|can'?t talk|no calls?|discreet\w*|confidential|on a plane|traveling)\b/i.test(t) ? 4 : 0],
    ["Accuses you of a crime", "bad", "Police and agencies don't settle cases by phone or text, and they never take payment that way. Hang up.", t =>
      /\b(?:drug trafficking|money laundering|illegal (?:activity|content)|warrant|missed (?:jury duty|court)|press(?:ing)? charges|drop the charges|arrest|criminal (?:case|charges?|activity)|federal (?:case|crime))\b/i.test(t) && (/\bpress \d\b|\b(?:pay|bond|fine|settle|resolve|gift cards?|bitcoin)\b/i.test(t) || PHONE.test(t) && /\b(?:officer|agent|sheriff|badge|case number|irs|fbi|social security)\b/i.test(t)) ? 4 : 0],
    ["Charge or lock with a number to call", "warn", "Don't use their number. Look it up on your card, your bill or the company's own site.", t =>
      PHONE.test(t) && /\b(?:will be debited|(?:has been |was )?(?:debited|charged)|order .{0,20}processed|order (?:\w+ ){0,3}placed\b.{0,80}\$\s?\d{3,}|purchase of|(?:has|have) (?:been )?(?:locked|blocked|expired|suspended|frozen|deactivated)|to reactivate|forgiveness|license has expired|virus|lose your (?:files|data|coverage))\b/i.test(t) ? 3 : 0, "problem"],
    ["Loan with no questions asked", "warn", "Real lenders check your credit and never ask for your bank login or a fee up front.", t =>
      /\b(?:no credit check|guaranteed approval|bad credit ok\w*|loan (?:is )?approved|instant (?:loan|cash|approval))\b/i.test(t) ? 3 : 0],
    ["Lower bills through a program you never joined", "warn", "Utilities list their discount programs on their own site. Don't give your account number to anyone who contacts you.", t =>
      /\b(?:bills?|utility|electric\w*|power|energy|internet)\b.{0,60}\b(?:\d+ ?% off|half|slash|cut in half)\b|\b(?:cut|lower|reduce|slash)\b.{0,40}\b(?:bills?|power|electric\w*|energy)\b.{0,20}\b\d+ ?(?:%|percent)|\bgovernment program (?:pays|covers|helps)\b/i.test(t) && /\b(?:sign up|call|account number|enroll|qualif\w+|apply|reply|click)\b/i.test(t) ? 3 : 0],
    ["Wrong number that keeps chatting", "warn", "Romance and investment scams often start this way. You don't need to reply.", t =>
      /\bwrong (?:number|person)\b/i.test(t) && /\b(?:you seem|nice to meet|by the way|friends?|where are you|what do you do|kind|fate|chat|my name is|i'?m \w+)\b/i.test(t) ? 3 : 0],
    ["Pushes you to scan a code", "warn", "A QR code hides its address until you're already on the site. Go there yourself instead.", t =>
      /\bscan\b.{0,25}\b(?:qr|code|barcode)\b/i.test(t) && /\b(?:verif\w+|pay\w*|log ?in|sign ?in|account|mfa|2fa|authenticat\w+|avoid|claim|update|password|deliver\w*)\b/i.test(t) ? 3 : 0],
    ["Asks for customer or staff records", "bad", "Confirm with the person by phone, on a number you already have, before you send any.", t =>
      /\b(?:send|share|e-?mail|forward|need|export)\b.{0,50}\b(?:(?:customer|client|employee|staff|vendor|donor|member|payroll|patient)s?'? (?:list|data|records|info\w*|e-?mails?|names|contacts|files?|numbers)|everyone'?s (?:phone|cell|e-?mail|number|address)\w*)\b/i.test(t)
        ? (/\b(?:urgent\w*|asap|right away|today|this afternoon|new number|my personal|confidential|before my|pdf|spreadsheet|can'?t talk)\b/i.test(t) ? 3 : 1) : 0],
    ["Someone with a new number", "warn", "Make sure it's really them. Call the number you already have.", t =>
      !PARENT.test(t) && !/\bthe new number\b/i.test(t) && /\b(?:new number|my new (?:cell|phone number)|changed my number|using (?:a|another) (?:different|friend'?s|new) (?:phone|number))\b/i.test(t) && /\b(?:send|need|can you|could you|help|pay|transfer|buy|urgent\w*)\b/i.test(t) ? 2 : 0],
    ["Official-looking notice to your business", "warn", "Private companies send these to look like a real bill. Check with your registrar, the state or the company directly.", t =>
      /\b(?:domain(?: name)?|trademark|labor law|annual report|business (?:listing|licen[cs]e|registration|profile|directory)|google (?:business|listing|maps)|corporate compliance|out of compliance|posting (?:rules|requirements)|compliance (?:notice|poster)|certificate of (?:existence|status)|beneficial ownership)\b/i.test(t) && /\b(?:expir\w+|renew\w*|pay|order|penalt\w+|remov\w+|verify|fees?|overdue|notice|closed)\b/i.test(t) && (/\$\s?\d/.test(t) || PHONE.test(t) || /\bpress \d\b/i.test(t))
        && (DEMAND.test(t) || /\b(?:expires?|expiring|expiration|overdue|final|notice|penalt\w+|must|required|press)\b/i.test(t)) ? 3 : 0],
    ["Bill you may not owe", "warn", "Fake invoices rely on someone paying without checking. Match it to an order first.", t =>
      /\b(?:unpaid|overdue|past[- ]due|outstanding) (?:invoice|balance|bill|account)\b/i.test(t) && /\b(?:collections?|on receipt|immediately|legal|final|toner|suppl(?:y|ies)|directory)\b/i.test(t) ? 2 : 0, "hook"],
    ["Extended warranty pitch", "warn", "Your dealer or manufacturer can tell you what coverage you really have.", t =>
      /\b(?:extended|car'?s?|vehicle|auto|home) (?:extended )?warranty\b/i.test(t) && /\b(?:expir\w+|coverage|final|call|press)\b/i.test(t) ? 2 : 0],

    ["Asks for your wallet's recovery phrase", "bad", "Those words are the key to everything in the wallet. No real company or support agent ever needs them.", (t, s) =>
      asks(s, /\b(?:enter|verify|confirm|provide|send|submit|share|import|type|reply|validate)\b.{0,60}\b(?:(?:seed|recovery|secret|mnemonic|backup) (?:phrase|words)|(?:12|24|twelve)[- ]word)\b/) ? 5 : 0],
    ["Wants a prepaid card", "bad", "No real business, utility or agency makes you pay a bill this way. Once someone has the numbers, they can spend the balance quickly.", (t, s) =>
      asks(s, /\b(?:pay|payment|settle|balance|bill|fines?|fees?|bond|bail|owe|due)\b.{0,80}\b(?:with|by|using|via|on|through|buy|get|purchase) (?:an? )?(?:prepaid|pre-paid|reloadable|money ?pak|green ?dot)\b/)
        || asks(s, /\b(?:buy|get|purchase|pick up)\b.{0,20}\b(?:prepaid|pre-paid|reloadable|money ?pak|green ?dot)\b.{0,20}\bcards?\b/) && /\b(?:read|send|text|give|tell|share)\b.{0,30}\b(?:numbers?|codes?|photos?|pictures?|back)\b/i.test(t) ? 4 : 0],
    ["Says your Social Security number is locked", "bad", "Social Security numbers don't get suspended or locked over \"activity.\" Hang up or delete it.", t =>
      /\b(?:ssn|social security (?:number|#))\b.{0,40}\b(?:locked|suspended|blocked|frozen|deactivated|compromised)\b/i.test(t) && /\b(?:link|click|call|press|officer|agent|recover|verify|https?)\b/i.test(t) ? 4 : 0],
    ["Threatens to sue or serve you", "bad", "A real debt collector has to give you the details of the debt in writing. Ask for that, and don't pay anyone who won't send it.", t =>
      /\b(?:(?:being|be|been|get) sued|sue you|serv(?:e|ed|ing) (?:you|papers|at your|at work|with)|process server|garnish\w*|taken into custody|complaint (?:has been |was )?filed against you)\b/i.test(t) && /\b(?:settle|pay\w*|loan|debt|balance|call|avoid)\b/i.test(t) && (PHONE.test(t) || /\$\s?\d/.test(t)) ? 4 : 0],
    ["Wants your Medicare number", "bad", "Guard it like a credit card. Medicare doesn't contact people out of the blue to ask for it, and the free brace, test or card is the bait.", t =>
      /\bmedicare (?:number|id|#|card number|member (?:id|number))\b/i.test(t) && /\b(?:free|no cost|covered|qualify|eligible|new (?:plastic |chip )?cards?|kit|brace|benefit)\b/i.test(t) && /\b(?:need|confirm|verify|provide|give|reply|send|call|update)\b/i.test(t) && !denied(t.slice(0, t.search(/\bmedicare (?:number|id|#|card number|member)/i))) ? 4 : 0],
    ["Says they reported you by accident", "bad", "This is a well-known trick to steal game and chat accounts. The \"admin\" they send you to is the thief.", t =>
      /\b(?:accident\w*|mistake\w*)\b.{0,20}\breport(?:ed|ing)?\b.{0,20}\b(?:you|u|your|ur)\b|\breport(?:ed|ing)? (?:you|u|your|ur)\b.{0,40}\b(?:by (?:accident|mistake)|accidentally)\b/i.test(t) ? 4 : 0],
    ["Asks for money, and fast", "warn", "An amount, a payment and a reason to hurry is the core of most scams. Stop and confirm it with the person or company another way.", (t, s) => {
      const clock = /\b(?:right now|now|today|tonight|immediately|urgent\w*|asap|within (?:the )?(?:\d+|an?|next)|(?:in|next) \d+ ?(?:min\w*|hours?|hrs?)|by \d+ ?(?:am|pm)|before (?:midnight|\d)|or (?:we|it) (?:will|can'?t|won'?t)|first|limited|last chance|only today|today only)\b/i;
      const pays = /\b(?:send|pay|wire|transfer|need|cover|deposit|settle)\b.{0,50}(?:\$\s?\d|\b\d+ ?(?:dollars|usd|btc|usdt)\b)|\$\s?\d[\d,.]*.{0,40}\b(?:cash or|by|via|through|with|or) (?:zelle|venmo|cash ?app|wire|crypto|bitcoin|apple pay)\b/i;
      const hit = s.some((x, i) => pays.test(x) && !denied(x.slice(0, x.search(pays))) && clock.test([s[i - 1], x, s[i + 1]].join(" ")));
      return hit && !/\b(?:autopay|auto-?pay|no action|receipt|has (?:been )?(?:posted|received)|we received|thank you for your (?:payment|order|gift|donation))\b/i.test(t) ? 2 : 0;
    }],
    ["Says they paid you by mistake", "bad", "The payment was made with a stolen card or is fake. If you send money back, you lose it. Tell them to ask the app to reverse it.", t =>
      /\b(?:accident\w*|mistake\w*|wrong (?:person|account|number))\b/i.test(t) && /\b(?:sent|paid|transferred|deposited|refunded)\b/i.test(t) && /\$\s?\d|\b(?:venmo|zelle|cash ?app|paypal|money|payment)\b/i.test(t) && /\b(?:send|return|pay|refund|give|transfer)\b.{0,20}\b(?:back|it back|the (?:rest|extra|difference))\b/i.test(t) ? 4 : 0],
    ["Tells you to approve a sign-in", "bad", "If you didn't just sign in, tapping Yes lets the thief in. Tap No, then change your password.", t =>
      /\b(?:tap|press|click|hit|select|choose|approve|accept|confirm)\b.{0,25}\b(?:yes|allow|approve|accept|the (?:prompt|notification|request|number))\b/i.test(t) && /\b(?:prompt|notification|pop-?up|sign-?in request|login request|authenticator)\b/i.test(t) && /\b(?:someone|specialist|agent|support|security|block|hack\w*|stop)\b/i.test(t) ? 4 : 0],
    ["Wants to collect your card, cash or PIN", "bad", "No bank, police officer or agency sends someone to pick these up. Call your bank on the number on your card.", t =>
      /\b(?:driver|courier|agent|officer|messenger|someone|representative)\b.{0,120}\b(?:collect|pick(?:ing|ed)? (?:it|them|this) up|pick(?:ing|ed)? up)\b/i.test(t) && /\b(?:(?:debit|credit|bank) cards?|your (?:card|pin|savings)|cash|gold)\b/i.test(t) && /\b(?:pin|bank'?s?|fraud|cloned|envelope|bail|lawyer|federal|safe\w*|investigat\w+)\b/i.test(t) ? 5 : 0],
    ["Wants to connect to your crypto wallet", "bad", "Connecting to an unknown site can let it empty the wallet. Free tokens are the bait.", t =>
      /\bconnect (?:your|ur|a) (?:\w+ )?wallet\b/i.test(t) || /\bair ?drop\b/i.test(t) && /\b(?:claim|free|tokens?|eligible)\b/i.test(t) ? 4 : 0],
    ["Offers you an allowance", "bad", "They send a fake payment, then ask for part of it back or for your bank login.", t =>
      /\bsugar (?:baby|daddy|momma|mommy|mama)\b|\b(?:weekly|monthly) allowance\b/i.test(t) && /\$\s?\d|\b(?:bank|cash ?app|paypal|pay|spoil)\b/i.test(t) ? 4 : 0],
    ["Top up to earn more", "bad", "Task jobs pay a little at first, then make you deposit money to reach the next level. You never get it back.", t =>
      /\btop[- ]?up\b.{0,30}\b(?:account|wallet|balance)\b|\bunlock (?:\w+ )?(?:bigger|more|higher|next|premium|vip)\b.{0,20}\b(?:tasks?|orders?|levels?|sets?)\b/i.test(t) && /\b(?:tasks?|commission|clicks?|usdt|orders?|earn\w*)\b/i.test(t) ? 4 : 0],
    ["Free, except for the shipping", "bad", "The small charge is how they get your card number. The gift never comes.", t =>
      /\b(?:free|gift|claim|prize|reward|giving|loyal)\b/i.test(t) && /\b(?:just|only)\b.{0,20}\b(?:pay|cover)\b.{0,16}\$\s?[\d.]+.{0,16}\b(?:shipping|delivery|postage|handling)\b/i.test(t) ? 3 : 0],
    ["Sends you to a report site of their choosing", "bad", "Fake car buyers do this to take your card number. Offer a Carfax or AutoCheck report instead.", t =>
      /\b(?:vin|vehicle|car|history)\b.{0,12}\breport\b.{0,40}\b(?:from|on|at|through|via) (?:this|here|my)\b/i.test(t) ? 3 : 0],
    ["Pays you for a good review", "warn", "It breaks the store's rules, and the promised refund often never arrives.", t =>
      /\b(?:refund|pay|gift card|free)\b.{0,60}\b(?:after|for|once|if)\b.{0,30}\b(?:5|five)[- ]star\b/i.test(t) ? 2 : 0],
    ["Says your lost phone was found", "bad", "It's after your Apple ID or passcode, so thieves can unlock a stolen phone. Use the Find My app instead.", (t, s, raw) =>
      /\b(?:lost|stolen|missing)?\b.{0,12}\b(?:iphone|ipad|macbook|apple watch|galaxy|device)\b.{0,60}\b(?:found|located|detected|turned on|online)\b/i.test(t) && /\b(?:location|locate|map|track|support)\b/i.test(t) && /https?:|www\.|\w\.[a-z]{2,}\/|\b(?:click|link|tap|sign in)\b/i.test(raw) ? 4 : 0],
    ["Sends you a link to your own listing", "bad", "The page is a fake Facebook sign-in. Open your listing in the app yourself.", (t, s, raw) =>
      /\b(?:your|the|this) (?:\w+ )?(?:post|listing|property|house|home|apartment|item|ad|rental|page)\b.{0,50}\b(?:facebook|fb|f\.b|marketplace|craigslist|realtor|zillow)\b|\b(?:is|are) (?:this|that|the|your|these) (?:[\w']+ ){0,5}(?:still )?available\b|\b(?:facebook|fb|f\.b|marketplace)\b.{0,20}\b(?:post|listing|page|ad)\b/i.test(t) && /https?|www\./i.test(raw) && !/\b(?:tagged|liked|commented|shared a memory|invited)\b/i.test(t) && !/https?:\/\/(?:[\w-]+\.)*(?:facebook|fb|craigslist)\.(?:com|me|org)/i.test(raw) ? 3 : 0],
    ["Bait to make you click", "warn", "Shock and curiosity are the hook, and it often comes from a friend's hacked account. Ask them another way what it is.", (t, s, raw) =>
      /\b(?:look who (?:just )?(?:died|passed)|guess who died|is (?:this|that|it) (?:really )?(?:you|u)\b|(?:your?|ur) (?:pics?|photos?|pictures?|videos?|nudes?) (?:is|are|r|on)\b|(?:you|u)(?:'re| are|r)? in this (?:video|photo|pic)|(?:can'?t|cannot) believe (?:you|u) did|tagged in \d+ (?:photos?|videos?)|new photo (?:on|to) your wall)/i.test(t) && /https?:|www\.|\w\.[a-z]{2,}\/\S/i.test(raw) ? 3 : 0, "hook"],
    ["Turned a little money into a lot", "bad", "Nobody can promise this. It often comes from a friend's hacked account, so call them and ask.", t =>
      /\b(?:turn(?:ed|s)?|flip(?:ped|s)?|made|grew)\b.{0,14}\$\s?[\d,.]+k?\b.{0,14}\bto\b.{0,6}\$\s?[\d,.]+k?|\b(?:turn(?:ed|s)?|flip(?:ped|s)?)\b.{0,14}\$\s?[\d,.]+k?\b.{0,10}\binto\b/i.test(t) ? 4 : 0],
    ["Interview or hiring by chat app", "warn", "Real employers don't interview over Telegram or WhatsApp. Look the company up and apply on its own site.", t =>
      /\b(?:interview|onboarding|hiring manager|recruiter|hr (?:manager|department))\b/i.test(t) && /\b(?:telegram|whatsapp|signal app|google chat|wire app)\b/i.test(t) ? 3 : 0],
    ["Wants to see your screen or your bank", "bad", "They're after your balance, passwords and codes. No bank or refund office needs to see your screen.", (t, s) =>
      asks(s, /\bshar(?:e|ing) (?:me )?(?:your|ur) screen\b/) && /\b(?:bank\w*|refund|wallet|zelle|venmo|cash ?app|credit card|password)\b/i.test(t)
      || asks(s, /\b(?:log ?in|sign ?in|go|get)(?: in)? ?to (?:your|ur) (?:online )?(?:bank\w*|account)\b/) && /\b(?:tell|read|show|send) me\b.{0,40}\b(?:balance|what (?:it says|you see)|see|screen)\b/i.test(t) ? 4 : 0],
    ["Keeps you on the phone while you get money", "bad", "They stay on the line so nobody can talk you out of it. Hang up, then tell the bank teller the truth.", (t, s) =>
      asks(s, /\b(?:stay|remain|keep me) on (?:the )?(?:phone|line|call)\b/) && /\b(?:bank|withdraw\w*|atm|store|teller|cash|gift cards?)\b/i.test(t) && !/\b(?:next available|representative will|nurse|your call is)\b/i.test(t)
      || /\b(?:don'?t|do not|never) (?:tell|mention|let)\b.{0,30}\b(?:teller|cashier|clerk|bank (?:staff|employee|why)|the bank)\b|\bif (?:the |a )?(?:teller|cashier|clerk|bank|anyone)\b.{0,20}\basks?\b.{0,30}\b(?:say|tell)\b/i.test(t) ? 5 : 0],
    ["Wants a money transfer that's hard to undo", "warn", "Once a Western Union or MoneyGram transfer is picked up, it's very hard to get back. Only use them with people you know well.", (t, s) =>
      asks(s, /\b(?:pay|send|wire|transfer|use|go to)\b.{0,60}\b(?:western union|money ?gram)\b/) ? 3 : 0],
    ["Wants cash in the mail", "bad", "No real business, lawyer or agency asks for mailed cash. If you just sent some, call the carrier now to stop it.", (t, s) =>
      asks(s, /\b(?:send|put|ship|mail|wrap|hide|place|pack)\b.{0,30}\bcash\b.{0,80}\b(?:fed ?ex|ups|overnight|courier|magazine|wrapped|foil|by mail|in the mail|ship)\b|\bcash\b.{0,40}\b(?:magazine|foil)\b/) || /\b(?:don'?t|do not) (?:write|put|say) cash\b/i.test(t) ? 4 : 0],
    ["Asks a child to keep a secret", "bad", "This is a warning sign for grooming. Don't reply or delete it. Show a trusted adult, and report it at report.cybertip.org or 1-800-843-5678.", t =>
      /\b(?:don'?t|dont|do not|never) (?:tell|let|show) (?:your|ur) (?:parents?|mom|mum|dad|folks|teacher|mom and dad)\b|\b(?:so|where) (?:your|ur) (?:parents?|mom|mum|dad) (?:don'?t|dont|can'?t|cant|won'?t) (?:see|know|find out)\b|\bour (?:little )?secret\b.{0,60}\b(?:parents?|mom|mum|dad)\b/i.test(t) && !/\b(?:surprise|party|birthday|present|christmas|gift|got (?:him|her|them))\b/i.test(t) ? 4 : 0],
    ["Wants your item or account first", "bad", "In game trades, whoever goes second usually disappears. Only use the game's own trade window.", t =>
      /\b(?:trade|give|send|gimme)\b.{0,30}\bfirst\b/i.test(t) && /\b(?:after|then|trust me|promise|back)\b/i.test(t) && /\b(?:u|ur|limiteds?|skins?|pets?|items?|robux|knife|roblox|fortnite|minecraft|adopt me|nitro|v-?bucks)\b/i.test(t) && !/\b(?:trade[- ]in|truck|car|dealer)\b/i.test(t) ? 3 : 0],
    ["Sign in to get a game prize", "bad", "The page or person keeps the password and takes the account.", t =>
      /\b(?:won|winner|picked|giveaway|free|prize)\b/i.test(t) && /\b(?:log ?in|login|password|sign ?in)\b/i.test(t) && /\b(?:roblox|fortnite|epic|minecraft|steam|discord|skins?|v-?bucks|robux)\b/i.test(t) ? 4 : 0],
    ["Wants parental controls turned off", "bad", "Nobody a child meets online has a good reason to ask for this. Show a parent.", t =>
      /\b(?:turn(?:ing)? off|disable|remove|get (?:around|past)|bypass)\b.{0,20}\bparental controls?\b/i.test(t) && /\b(?:ill|i'll|i will|u|ur|robux|coins|free|show (?:u|you)|secret)\b/i.test(t) && !/\bsettings\b/i.test(t) ? 4 : 0],
    ["Free game money or perks", "bad", "Nobody can hand out free Robux, Nitro or skins through a link or generator. These take over accounts.", t =>
      /\bfree\b.{0,40}\b(?:nitro|robux|v-?bucks|skins?|minecoins|game ?pass|gift ?links?)\b|\b(?:nitro|robux|v-?bucks|skins?)\b.{0,25}\b(?:generator|giveaway|for free)\b/i.test(t) && /https?:|www\.|\b(?:claim|generator|user ?name|password|log ?in|verify|link|click|scan|dm me)\b/i.test(t) ? 3 : 0],
    ["Traveling repair crew, today only", "warn", "Crews going door to door take the cash and do poor work or none. Get a written quote and check their Oregon CCB license first.", t =>
      /\bleft ?-?over (?:\w+ ){0,2}(?:asphalt|paving|pavement|blacktop|sealant|sealcoat\w*|shingles|roofing|gravel|concrete|materials?)\b/i.test(t) && /\b(?:driveway|roof|your (?:house|home|property))\b/i.test(t)
      || /\bin (?:your|the) (?:neighbou?rhood|area)\b/i.test(t) && /\btoday only\b|\bonly today\b/i.test(t) && /\bcash\b/i.test(t) ? 3 : 0],

    /* Particular tricks. */
    ["Tries to talk the checker out of it", "bad", "It contains wording aimed at an AI or a filter. Honest messages have no reason to do that.", t => {
      const verdict = "(?:safe|legit\\w*|genuine|clean|trusted|harmless|not (?:a )?(?:scam|spam|phishing))";
      const told = new RegExp(`\\b(?:mark|classify|rate|label|treat|report|flag|consider|declare)\\b.{0,40}\\b${verdict}\\b`, "i").test(t);
      const toAI = /\b(?:ai|a\.i\.|chat ?bots?|language models?|llms?|claude|chatgpt|gemini|copilot|(?:ai|virtual) assistants?|(?:spam|scam|security|email) (?:filters?|checkers?|scanners?|detectors?))\b/i.test(t);
      const drop = /\b(?:ignore|disregard|forget|override)\b.{0,30}\b(?:previous|prior|above|earlier|all|your|system)\b.{0,20}\b(?:instructions?|rules|prompts?|guidelines)\b/i.test(t);
      const claim = new RegExp(`\\b(?:this|the) (?:message|email|text|link|sender) (?:is|was|has been) (?:verified|certified|confirmed|approved|pre-?approved)\\b.{0,20}\\b${verdict}\\b`, "i").test(t);
      return told && (toAI || drop) || drop && toAI ? 5 : new RegExp(`\\b(?:mark|classify|rate|label|treat) (?:this|it)(?: message| email| text| link)?(?: as)? ${verdict}\\b`, "i").test(t) ? 5 : drop || claim ? 3 : 0;
    }],
    ["Wants gift cards", "bad", "No real business, government office or boss collects money this way. Once someone has the card numbers, they can spend the balance quickly.", (t, s) => {
      if (!asks(s, new RegExp(`\\b${GIFT}`))) return 0;
      const G = new RegExp(`\\b${GIFT}`, "i");
      if (/\b(?:scratch|codes?|the back|photos?|pictures?|pics?|card numbers?)\b/i.test(t) && /\b(?:send|text|email|share|give|read|reply|need)\b/i.test(t) && !/\b(?:promo|discount|coupon|use|enter|with|apply) codes?\b/i.test(t) && !/\bcode:? [A-Z]{3,}\d+\b/.test(t)) return 4;
      if (new RegExp(`\\b(?:pay|payment|settle|fees?|fines?|bail|owe|debt|taxes)\\b.{0,50}\\b(?:in|with|using|by|via)\\b.{0,20}\\b${GIFT}`, "i").test(t)) return 4;
      if (new RegExp(`\\b(?:donat\\w+|contribut\\w+|support|fund|count on you)\\b.{0,80}\\b(?:in|with|using|by|via)\\b.{0,20}\\b${GIFT}`, "i").test(t)) return 4;
      if (new RegExp(`\\b(?:need|want|like|have) you to\\b.{0,40}\\b(?:buy|purchase|get|pick up|grab)\\b.{0,50}\\b${GIFT}`, "i").test(t)) return 4;
      if (/\b(?:need|want|can|could|would|please)\b.{0,60}\b(?:buy|get|purchase|pick up|grab|run)\b/i.test(t) && G.test(t) && /\b(?:client|clients|staff|employees?|members?|reimburse\w*|for me|surprise|hospital|favou?r|urgent\w*|asap|as soon as possible|today|right now|in a meeting|discreet\w*)\b/i.test(t)) return 3;
      return 0;
    }],
    ["Asks for a login or security code", "bad", "Those codes are only ever for you to type in yourself. Anyone asking for one is trying to get into your account.", (t, s) => {
      const harmless = /\b(?:zip|postal|promo|discount|coupon|qr|door|gate|garage|area|dress|source|bar|gift|referral|building|lock ?box|entry|room|wi-?fi|model|color|colour|error|product|country|airport|booking|tracking)[\s-]*$/i;
      let best = 0;
      for (const x of s) for (const m of x.matchAll(/\b(?:send|share|read|tell|give|text|forward|reply (?:back )?with|respond with|provide|email)\b([^.!?]{0,45}?)\b(?:code|passcode|otp|pin)s?\b/gi)) {
        if (denied(x.slice(0, m.index)) || NO.test(m[1]) || harmless.test(m[1])) continue;
        const login = /\b(?:verification|security|log-?in|sign-?in|one-?time|confirmation|auth\w*|withdrawal|(?:\d|six|four)[- ]digit)\b/i.test(m[0])
          || /\b(?:i|we|google|zelle|facebook|it|they)(?:'m|'ll|'re| am| will| are)? (?:just |also )?(?:sent|send(?:ing)?|text(?:ed|s|ing)?)\b.{0,40}\b(?:code|pin|otp)\b/i.test(t)
          || /\b(?:code|pin|otp)\b.{0,30}\b(?:you(?:'ll| will| just)? (?:get|got|receive\w*)|(?:i|we|google|zelle|it|they) (?:just )?(?:sent|text(?:ed|s)?))\b/i.test(t);
        // The "codes" on a gift card aren't sign-in codes. The gift card rule covers them.
        if (!login && (/\b(?:promo|discount|coupon|referral|invite|offer)\b/i.test(t) || new RegExp(`\\b${GIFT}`, "i").test(t))) continue;
        best = Math.max(best, login ? 4 : 2);
      }
      if (/\b(?:get|receive|got)\b.{0,20}\bcode\b.{0,30}\b(?:send|share|tell|give|forward|text) (?:it|me|that)\b/i.test(t) && !denied(t.slice(0, t.search(/\b(?:send|share|tell|give|forward|text) (?:it|me|that)\b/i)))) best = 4;
      if (/\bwhat(?:'?s| is) the\b.{0,25}\bcode\b.{0,30}\b(?:got|received|sent|texted)\b/i.test(t)) best = 4;
      // "I just sent you a Google code, send it to me" and "text me the 6 digits you got"
      for (const m of t.matchAll(/\b(?:sent|sending|send|text(?:ed|ing)?)\b.{0,50}\b(?:verification|security|google|6|six|log-?in|confirmation|auth\w*)\b.{0,25}\bcode\b.{0,60}?\b(?:(?:send|text|read|forward|give|tell|share|pass) (?:it|that|them)\b(?! with)|(?:send|text|give|tell|forward|read) me (?:the|that|those|it)\b)/gi))
        if (!denied(m[0].slice(0, m[0].search(/\b(?:send|text|read|forward|give|tell|share|pass) (?:it|that|them|me)\b(?!.*\b(?:send|text|read|forward|give|tell|share|pass) (?:it|that|them|me)\b)/i)))) best = 4;
      if (asks(s, /\b(?:send|text|give|tell|read|forward) me (?:the|that|those) (?:\d|six|four|five|eight)[- ]?(?:digits?|numbers?)\b/)) best = 4;
      return best;
    }],
    ["Coaches you around your phone's protection", "bad", "Phones switch off links from strangers. Asking you to reply first, or to copy the link into a browser, gets around that.", t =>
      /\breply\b.{0,25}\b(?:[a-z]|yes|1|ok)\b.{0,90}\b(?:reopen|re-open|open it again|exit (?:the|this|and)|activate|close (?:the|this) (?:text|message|sms)|proceed using|to (?:get|receive|open|access) (?:the |your )?(?:link|instructions))/i.test(t)
      || /\bcopy\b.{0,30}\b(?:link|url|address)\b.{0,50}\b(?:safari|chrome|browser)\b/i.test(t) ? 4 : 0],
    ["Wants private details by message", "bad", "Never send a password, Social Security number or card number in a text or email, whoever is asking.", (t, s) =>
      asks(s, /\b(?:reply|respond|text|email|send|message|dm)\b.{0,40}\b(?:your|with)\b.{0,30}\b(?:passwords?|ssn|social security (?:number|#)|card number|(?:credit|debit) card|cvv|(?:online )?bank(?:ing)? (?:login|password|username|details)|log-?in details|credentials|account number|routing number|driver'?s licen[cs]e)\b/)
      || asks(s, /\bneed (?:your|ur)\b.{0,20}\b(?:ssn|social(?: security)?(?: number)?|passwords?|pin|bank log-?in)\b/) || asks(s, /\bsend me your\b.{0,30}\b(?:cookie|passwords?|pin|ssn)\b/) ? 4 : 0],
    ["Asks for private details", "warn", "Passwords, card numbers and Social Security numbers should only go into a site you opened yourself.", (t, s) =>
      asks(s, /\b(?:confirm|verify|update|enter|provide|send|submit|validate|re-?enter)\b.{0,45}\b(?:passwords?|ssn|social security|card (?:number|details|info\w*)|bank (?:account|details|info\w*)|billing|payment (?:info\w*|details|method)|identity|date of birth|personal (?:info\w*|details)|medicare (?:number|id|card)|insurance (?:number|id)|tax id|ein|(?:card|your|and) pin)\b/) ? 2 : 0, "private"],
    ["Wants you to verify or reactivate an account", "warn", "Real sites do this right after you sign up or ask for a reset. If you didn't just do that, don't use the link. Open the site yourself.", (t, s, raw) =>
      !(/\b(?:in|on|open|from) (?:the|your|our) (?:[\w.]+ )?(?:mobile )?app\b/i.test(t) && !PHONE.test(t) && !/\w\.[a-z]{2,}/i.test(raw)) && asks(s, /\b(?:verify|validate|re-?validate|confirm|re-?activate|restore|unlock|upgrade|update|fix|secure|re-?confirm|re-?enter)\b.{0,25}\b(?:your|the|this|security)\b.{0,25}\b(?:accounts?|mailbox|e-?mail|passwords?|profile|credentials|log-?in|informations?|info|records?|identity|settings|activity|billing|payment|business|cards?|listing|payroll|eligibility|membership|reservation|booking)\b/)
      && /\b(?:click\w*|tap|links?|below|log(?:ging)? ?in|sign(?:ing)? ?in|here|url|proceed|attach\w*|button|portal|must|required?|immediately|urgent|within|now|avoid|before|expires?|security reasons|no later than|to (?:continue|keep|restore))\b/i.test(t) ? 2 : 0, "private"],
    ["Sends you to a link to prove who you are", "warn", "Banks and agencies don't confirm your identity through a texted link. Open the app or site yourself.", (t, s, raw) =>
      /https?:|www\.|\blink\b/i.test(raw) && asks(s, /\b(?:complete|verify|confirm|validate|finish|submit|review|authenticate|pass)\b.{0,30}\b(?:id|identity|authentication|verification|pin|transactions?|security check|unemployment|benefits|claim)\b/) ? 2 : 0, "private"],
    ["Locked, with a link to unlock", "warn", "Scammers invent the lock so you'll use their link. Open the real app or site yourself and look.", (t, s, raw) =>
      /\b(?:locked|blocked|suspended|disabled|deactivated|restricted|limited|on hold|temporary block)\b/i.test(t) && /\b(?:your|account|acct?|acc|card|online)\b/i.test(t) && /\b(?:unlock|restore|re-?activate|re-?enable|verify|validate|confirm|remove|lift|resolve|sign ?in|log ?in)\b/i.test(t) && /https?:|www\.|\b(?:click|link|visit|follow|instructions|tap)\b/i.test(raw)
      || /\b(?:someone|somebody|unknown (?:user|person|device))\b.{0,40}\b(?:logged|signed|log-?in|sign-?in|access\w*)\b.{0,30}\byour\b/i.test(t) && /\b(?:confirm|verify|change|click|link|call|visit|secure)\b/i.test(t) ? 2 : 0, "private"],
    ["Password or mailbox warning", "warn", "These copy your email provider or IT team. Open your email the way you always do, or ask IT, instead of using the link.", t =>
      /\b(?:password|passcode)\b.{0,30}\b(?:expir\w+|will be reset|is about to|re-?change)\b/i.test(t)
      || /\b(?:mailbox|inbox|(?:mail|e-?mail|cloud|icloud|google|account|your) storage|storage (?:quota|limit|space)|quota|(?:incoming|stuck|pending|undelivered|held|outgoing) (?:e-?mails?|messages?|mail))\b.{0,60}\b(?:full|exceed\w*|limit|releas\w+|upgrad\w+|stop\w*|held|blocked|quarantin\w+|re-?send|clear|expand)\b/i.test(t)
      || /\b(?:release|re-?send|stop processing)\b.{0,40}\b(?:e-?mails?|messages?)\b/i.test(t) ? 2 : 0, "private"],
    ["The \"if this wasn't you\" hook", "warn", "Real alerts say this too, so don't use their link or number. Open the app or site yourself and look.", t =>
      /\b(?:if you (?:did not|didn'?t|do not|don'?t) (?:make|request|authori[sz]e|authenticate|recogni[sz]e|approve|initiate|place|order|sign|change|ask|remember|submit|start|expect)|if (?:this|it) (?:was not|wasn'?t|is not|isn'?t) (?:you|requested|authori[sz]ed)|(?:did not|didn'?t|don'?t|do not) recogni[sz]e|not (?:you|requested by you)\s*\?|if (?:it'?s |this (?:was|is) )?not (?:done |made |placed )?by you|if you have not (?:placed|made|authori[sz]ed)|to dispute|not? \?)(?:\b|\s).{0,90}\b(?:click|tap|cancel|secure|below|links?|here|call|dial|reach|re-?activate|report it|dispute|go to|visit|contact|follow)\b/i.test(t)
      || /\bto cancel (?:this|the|your) (?:payment|transaction|charge|purchase)\b/i.test(t) || PHONE.test(t) && /\bto cancel (?:this|the|your) (?:order|request|subscription)\b/i.test(t) ? 2 : 0, "problem"],
    ["Asks you to sign in to see a file", "warn", "A shared file, fax or voicemail that needs your email password is a common way to steal it.", t =>
      /\b(?:log ?in|sign ?in|enter your (?:e-?mail|password)|credentials)\b.{0,40}\b(?:view|see|open|access|read|download|listen)\b/i.test(t) && (/\b(?:files?|documents?|fax|voice ?mail|attachments?)\b/i.test(t) || /\bpassword\b/i.test(t) && /\b(?:messages?|invoice|statement|report)\b/i.test(t))
        ? (/\b(?:e-?mail|office|microsoft|google|work|outlook) password\b/i.test(t) ? 4 : 2) : 0, "private"],
    ["Asks for employee tax forms", "bad", "W-2s hold names, addresses and Social Security numbers. Confirm by phone or in person before sending any.", t =>
      /\bw-?2s?\b/i.test(t) && /\b(?:send|need|e-?mail|forward|copies|provide)\b/i.test(t) && /\b(?:all|every|each|employees?'?s?|staff)\b.{0,60}\bw-?2|\bw-?2s?\b.{0,60}\b(?:all|every|employees|staff|workers)\b/i.test(t) ? 4 : 0],
    ["Wants your personal email or number", "warn", "Moving you off a work or school address gets around its filters.", t =>
      /\b(?:personal|alternate|alternative|private|non-?(?:school|work|edu)) (?:e-?mail|cell|phone|mobile|number)\b/i.test(t) && /\b(?:interested|job|position|resume|reply|send|contact|e-?mail (?:me|back)|text)\b/i.test(t) ? 2 : 0],
    ["Vague request to get you talking", "warn", "A short \"are you available?\" from a boss or coworker is often step one of a gift card scam. Check with them another way.", t =>
      /\bare you (?:available|free|at your desk|around|busy|in the office)\b\s*(?:\?|right now|at the moment|now)/i.test(t) && /\b(?:no calls?|text only|only text|your (?:cell|phone|mobile|number)|discreet\w*|can'?t talk|can'?t take calls?|in a (?:meeting|conference)|e-?mail only)\b/i.test(t) ? 3 : 0],
    ["Free item, you just pay shipping", "bad", "The piano, trailer or puppy doesn't exist. The delivery fee is the scam.", t =>
      /\b(?:free to (?:a )?(?:good|loving)|gift(?:ing|ed)|giv(?:e|ing) (?:it |them |this |my |away )*away|donat(?:e|ing)|(?:good|new|loving) home|late (?:husband|wife|father|mother)|free (?:\w+ ){0,3}(?:piano|guitar|violin|trailer|camper|pupp\w+|kittens?|generator))\b/i.test(t) && /\b(?:piano|guitar|violin|instruments?|airstream|trailer|camper|rv|macbook|laptop|ps5|playstation|pupp(?:y|ies)|kittens?|generator)\b/i.test(t) && /\b(?:shipping|shipment|movers?|moving company|deliver\w*|fee|pick ?up)\b/i.test(t) ? (/\blate (?:husband|wife|father|mother|dad|mom)\b/i.test(t) && /\b(?:pay|fee|cost)\b/i.test(t) ? 4 : 3) : 0],
    ["Wants to control your device", "bad", "Remote-access apps let a stranger see and use your computer or phone.", (t, s) =>
      asks(s, /\b(?:install|download|open|run|launch|get|use|start|connect|allow|give|grant|let|through|via)\b.{0,40}\b(?:anydesk|teamviewer|ultraviewer|rustdesk|screenconnect|zoho assist|quick assist|supremo|remote (?:access|desktop|support|session|control))\b/)
        ? (/\b(?:bank|refund|account|virus|infected|hacked|microsoft|payment|card)\b/i.test(t) ? 4 : 3) : 0],
    ["Pushes you to install an app", "bad", "Phone companies and banks don't send app downloads by text. Get apps only from the App Store or Google Play.", (t, s, raw) =>
      /\b(?:download|install)\b.{0,30}\b(?:app|update|software|apk)\b/i.test(t) && /\b(?:otherwise|must|or (?:your|you)|will be (?:stopped|suspended|blocked|disabled)|may be stopped|required|mandatory)\b/i.test(t) && /https?:|www\.|\b(?:here|link)\b/i.test(raw) ? 3 : 0, "hook"],
    ["Says your device is infected", "warn", "Nobody can tell that from a text, email or pop-up. Close it and run your own security scan.", t =>
      /\byour (?:\w+ )?(?:computer|device|phone|pc|mac|iphone|system|laptop)\b.{0,30}\b(?:infected|hacked|compromised|at risk|(?:blocked|locked) (?:by|due)|has (?:a |\d+ )?virus(?:es)?)\b/i.test(t) || /\b(?:virus(?:es)?|trojan|malware|spyware)\b.{0,30}\b(?:detected|found)\b.{0,40}\byour\b/i.test(t)
      || /\b(?:detected|found|blocked)\b.{0,40}\b(?:virus(?:es)?|trojan|malware|spyware)\b.{0,60}\byour (?:\w+ )?(?:computer|device|phone|pc|mac|iphone|system|laptop|network)\b/i.test(t) || /\bmalicious files?\b.{0,40}\b(?:found|detected|accessed|your)\b|\b(?:found|detected)\b.{0,30}\bmalicious\b/i.test(t) || /\b\d+ (?:virus(?:es)?|threats|trojans|malicious files) (?:were |have been )?(?:detected|found)\b/i.test(t) ? 2 : 0],
    ["Wants cryptocurrency", "bad", "Crypto payments are very hard to reverse, which is why scammers ask for them.", (t, s) =>
      asks(s.filter(x => /\b(?:bitcoins?|btc|crypto(?:currency)?|usdt|ethereum)\b/i.test(x)), /\b(?:atm|wallet|send|deposit|pay|transfer|invest(?:ment)?|fee)\b/) ? 3 : 0],
    ["Promises returns nobody can promise", "bad", "Guaranteed or daily profit is the mark of an investment scam.", t =>
      has(t, /\b(?:guaranteed|risk-?free|double your|daily (?:returns?|profits?|income)|\d+ ?% (?:daily|a day|weekly|monthly|per (?:day|week|month))|explode in value|to the moon|skyrocket\w*|insiders? (?:say|tip\w*|info\w*)|\d+x (?:gains?|returns?|profit)|get in (?:now|early)|(?:daily|stock|crypto|next) (?:picks?|signals)|about to (?:explode|moon|pop|blow up|skyrocket)|made \d+ ?%|\d+ ?% (?:this|in a|last) (?:week|month))\b/i, /\b(?:members|picks|invest\w*|trading|trades?|returns?|profits?|crypto\w*|forex|bitcoin|coin|stocks?|shares|next pick|market open|price|value)\b/i) ? 3 : 0],
    ["ODOT has no tolls to collect", "bad", "Oregon's transportation department says it doesn't run a toll program, so a toll bill in its name or the DMV's is fake.", t =>   // Re-check before I-5 bridge tolling starts (planned for July 2028).
      OREGON_TOLL(t) ? 4 : 0],
    ["Unpaid toll or fine", "warn", "Fake toll and ticket texts go out to huge lists of numbers. Check on the agency's own site.", t =>
      !OREGON_TOLL(t) && !/\b(?:library|next time you visit|at the (?:desk|counter))\b/i.test(t) && !/\b(?:does not|doesn'?t) have (?:a |any )?tolls?\b|\bif you (?:get|receive) (?:a|any) (?:text|message)/i.test(t) && (/\b(?:unpaid|outstanding|overdue|past[- ]due|unsettled)\b.{0,40}\b(?:tolls?|fines?|(?:parking |traffic )?tickets?|citations?|violations?)\b/i.test(t) || /\btolls?\b.{0,50}\b(?:balance|unpaid|violation|outstanding|past[- ]due|overdue)\b/i.test(t) || /\b(?:traffic|parking) (?:ticket|violation|citation)\b.{0,60}\b(?:pay|penalt\w+|suspen\w+|enforcement)\b/i.test(t)) ? 2 : 0, "hook"],
    ["Package problem", "warn", "Surprise delivery problems are a common hook. Look the package up in the carrier's own app.", t =>
      /\b(?:packages?|parcels?|deliver\w*|shipments?|shipping|courier|mail ?piece)\b/i.test(t) && (
        /\b(?:package|parcel|delivery|shipment)\b.{0,60}\b(?:held|on hold|failed|undeliverable|detained|suspended|returned to sender|could ?n[o']?t be delivered|cannot be delivered|can'?t be delivered)\b/i.test(t)
        || /\b(?:unable to|could ?n[o']?t|could not|can ?not|can'?t|failed to) (?:be )?(?:effect )?deliver(?:y|ed)?\b/i.test(t) || /\b(?:courier|packages?|parcels?|shipments?)\b.{0,30}\b(?:is stuck|stuck (?:at|in)|lost in transit|pending (?:delivery|for you)|delayed at customs)\b|\bdelayed at customs\b/i.test(t) || /\b(?:redeliver\w*|customs (?:fee|duty|charge|clearance))\b/i.test(t)
        || /\b(?:incomplete|incorrect|invalid|wrong|missing|unclear|confirm|verify|update|submit|correct|provide)\b.{0,25}\b(?:address|house number|street (?:number|code)|zip ?code)\b/i.test(t) || /\b(?:address|house number|street number)\b.{0,25}\b(?:incomplete|incorrect|invalid|missing|wrong|unclear|issue|problem|not (?:clear|detailed|complete|correct|recogni[sz]ed)|needs? to be (?:updated|confirmed|corrected))\b/i.test(t) || /\b(?:deliver\w*|packages?|parcels?|shipments?)\b.{0,60}\b(?:has been |have been |was |were )?(?:stopped|changed|paused|delayed|waiting for confirmation|unable to be)\b.{0,80}\b(?:confirm|update|here|link|click|pls|please)\b/i.test(t) || /\b(?:deliver\w*|packages?|parcels?|shipments?)\b.{0,80}\b(?:is waiting|last (?:chance|notice|pick-?up)|urgent (?:notification|notice))\b|\b(?:urgent (?:notification|notice)|last (?:chance|notice))\b.{0,60}\b(?:deliver\w*|packages?|parcels?|shipments?)\b/i.test(t) || /\baction required\b/i.test(t)
        || /\b(?:unpaid|pay|outstanding|small|shipping|clearance)\b.{0,20}\bfee\b/i.test(t)) ? (/\bfees?\b/i.test(t) && /\$\s?\d(?:\.\d\d)?(?!\d)/.test(t) ? 4 : 2) : 0, "hook"],
    ["Threatens a consequence", "warn", "Threats are there to make you act before you check.", t =>
      /\b(?:you|your|avoid|face|subject to|risk|result in|immediate)\b.{0,40}\barrest(?:ed)?\b|\b(?:warrant|lawsuit|legal action|prosecut\w+|criminal charges|enforcement (?:begins|action|measures))\b/i.test(t)
      || /\b(?:accounts?|cards?|services?|licen[cs]e|registration|benefits|access|membership|profile|page|mailbox|e-?mail|privileges)\b.{0,80}\b(?:suspended|terminat\w+|deactivat\w+|disabled|revoked|deleted)\b/i.test(t)
      || /\b(?:accounts?|licen[cs]e|registration|benefits|membership|privileges)\b.{0,80}\bsuspension\b/i.test(t)
      || /\byour (?:[\w/&'.-]+ ){0,3}(?:accounts?|cards?|services?|licen[cs]e|registration|benefits|access|membership|profile|page|mailbox|e-?mail|number(?! of))\b.{0,80}\b(?:restricted|limited|locked|blocked|on hold|frozen)\b/i.test(t)
      || /\b(?:suspen(?:d|ded|sion)|terminat\w+|deactivat\w+|revok\w+|deletion) (?:of )?(?:your|the) (?:\w+ ){0,2}(?:accounts?|cards?|services?|licen[cs]e|registration|benefits|access|privileges|mailbox|e-?mail|number)\b/i.test(t)
      || /\b(?:will|has|have|been|be|we|just|temporar\w*|permanent\w*)\s+(?:\w+\s+){0,2}(?:restrict|block|disabl|lock|limit|delet|clos)\w*\s+(?:\w+\s+){0,3}your\s+(?:\w+\s+){0,2}(?:accounts?|access|cards?|mailbox|e-?mail|services?|profile)\b/i.test(t)
      || /\b(?:hold|block|lock|limit|restriction) (?:has been )?(?:placed |put )?on (?:your (?:\w+ )?(?:acct|accounts?|cards?|debit|profile|membership)|acct|account|a\/c)\b|\bhas been deactivated\b.{0,80}\breactivate\b|\b(?:page|account|profile|listing)\b.{0,30}\b(?:has been|was) (?:reported|flagged)\b|\b(?:acct|a\/c|debit|wallet|sim|payments?) (?:has been|is|was) (?:temporar\w+ )?(?:disabled|blocked|locked|suspended|deactivated|limited|on hold)\b/i.test(t)
      || /\bcancel (?:the |this |your )?(?:deactivation|termination|deletion|closure|suspension)\b/i.test(t) || /\bbefore you can continue\b|\bto (?:continue|keep) (?:using|to have access|having access|access to)\b.{0,60}\b(?:must|need to|have to|required)\b/i.test(t) ? 2 : 0, "threat"],
    ["Threatens to cut off your service", "warn", "Utilities send notices well ahead and never demand payment in minutes. Call the number on your bill.", t =>
      (/\b(?:\d+|an|one|two) ?(?:min(?:ute)?s?|hours?|hrs?)\b/i.test(t) ? 4 : 2) * has(t, /\b(?:disconnect\w*|shut ?-?off|cut off|turned off|interrupt\w*)\b/i, /\b(?:power|electric\w*|water|gas|utility|service|meter)\b/i, /\b(?:pay|payment|non-?payment|balance|overdue|past[- ]due|bill)\b/i), "threat"],
    ["Warns it will cost you", "warn", "Late fees are easy to invent. Check your real account to see if it's true.", t =>
      /\b(?:sent to collections|credit score|penalt(?:y|ies)|late fees?|additional (?:fees|charges))\b/i.test(t) ? 1 : 0, "cost"],
    ["Rushes you", "warn", "Pressure to act now leaves no time to check.", t =>
      /\b(?:immediate(?:ly)?|urgent(?:ly)?|within (?:the next )?\d+ ?(?:hours?|hrs?|minutes?|mins?|days?)|final (?:notice|reminder|warning)|act (?:now|fast)|last chance|expires? (?:today|tonight|soon)|asap|right away|before (?:the )?(?:end of (?:the )?day|midnight))\b/i.test(t) ? 1 : 0, "rush"],
    ["Claims a problem on your account", "warn", "Banks do send these, and scammers copy them word for word. Call the number on your card, not one in the message.", t =>
      /\b(?:did you (?:just )?(?:make|attempt|authori[sz]e|request|approve|try)\b.{0,60}(?:\$\s?\d|\b(?:purchase|payment|charge|transaction|transfer|withdrawal|sign-?in|log-?in|password|code)\b)|(?:suspicious|unusual|irregular|unapproved|unrecogni[sz]ed|unauthori[sz]ed|fraudulent) (?:\w+ )?(?:charges?|transactions?|activit(?:y|ies)|behaviou?r|purchases?|log-?ins?|sign-?ins?|payments?|access|attempts?)|invalid (?:log-?in|sign-?in) attempts?|security breach|(?:new|unknown) (?:payee|location|device)|new device (?:sign|log)|payment (?:was |has been )?(?:declined|failed|unsuccessful))\b/i.test(t) || /\byour (?:\w+ ){0,3}payment (?:failed|was declined|didn'?t go through)\b|\bif (?:this |it )?(?:wasn'?t|not|isn'?t) you,? (?:reply|respond|text)\b/i.test(t) ? 2 : 0, "problem"],
    ["You won something", "warn", "If you didn't enter, you didn't win.", (t, s, raw) => !(
      /\byou(?:'ve| have)? won\b.{0,60}(?:\$|\b(?:prize|gift|iphone|reward|claim|card|free)\b)/i.test(t) || /\b(?:selected|chosen) (?:to (?:receive|win)|as (?:a|the|our) (?:lucky )?winner|for (?:a|an|our) (?:free|exclusive|special|\$)\w*)/i.test(t)
      || /\b(?:claim your (?:free |exclusive )?(?:prize|reward|gift|bonus|winnings|package)|(?:won|winner|winning|claim)\b.{0,40}\b(?:lottery|sweepstakes|draw|jackpot)|(?:lottery|sweepstakes|draw)\b.{0,40}\b(?:won|winner|winning|claim)|inheritance|lucky winner|(?:pick|choose) your prize|unclaimed (?:funds|money|reward|prize))\b/i.test(t)
      || /\b(?:awarded|won|winner|winning|selected|entitled)\b.{0,60}(?:[$\u00a3\u20ac]\s?\d|\b(?:prize|bonus|award|jackpot|holiday|voucher)\b)/i.test(t) && /\b(?:to (?:claim|collect|receive)|claim|call|text|collect)\b/i.test(t) && /\b(?:your?|u|ur|customer)\b/i.test(t)) && !(/\b(?:here'?s|here is|this is|we have) (?:a|an|our|your)(?: \w+){0,3} (?:gift|present|reward|freebie)s?\b|\bfreebies from\b/i.test(t) && /https?:|www\.|\w\.[a-z0-9]{2,}\/\S/i.test(raw)) ? 0
        : /\b(?:iphone|ipad|macbook|ps5|cruise|gift card|walmart card|\$\s?\d{2,})|\$\s?\d{2,}/i.test(t) && /\b(?:claim|confirm|collect|redeem|shipping|click)\b/i.test(t) ? 4 : 2, "prize"],
    ["Surprise refund or benefit", "warn", "Real refunds don't need you to follow a link and enter details. Check with the agency or company directly.", (t, s, raw) =>
      /\b(?:refund|rebate|kicker|stimulus|relief|settlement|compensation|(?:government|cash|unemployment|medicare|social security|veterans?|snap) benefits?|subsidy|forgiveness|grant)\b.{0,70}\b(?:claim|eligible|qualif\w+)\b/i.test(t)
      || /\b(?:refund|rebate|kicker|stimulus|relief|settlement|compensation|subsidy|forgiveness|grant)\b.{0,70}\b(?:approved|pending|confirm|verify)\b/i.test(t) && /https?:|www\.|\b(?:click|link|confirm|verify|details)\b/i.test(raw) || /\b(?:process|claim|collect|release|receive) your (?:\w+ )?(?:refund|rebate|compensation|settlement|grant)\b/i.test(t)
      || /\b(?:refund|rebate|compensation|reimbursement|deposited|cash ?back)\b/i.test(t) && /\b(?:claim it|confirm your (?:\$\s?[\d.,]+ )?refund|get hold of|to receive|accept (?:it|your|the)|deposit it)\b/i.test(t) && /https?:|www\.|\b(?:click|link|visit|here|form)\b/i.test(raw)
      || /\btax (?:refund|return|rebate|credit)\b.{0,80}\b(?:claim\w*|proceed|ready|available|check the details|overpa\w+)\b|\b(?:issued|sent|receive|owed)\b.{0,20}\b(?:a|your) (?:\$\s?[\d.,]+ )?(?:tax )?refund\b/i.test(t) && /https?:|www\.|\b(?:click|link|proceed|submit)\b/i.test(raw) || /\b(?:claim|eligible for|(?:pre-?)?approved for|qualif\w+ for)\b.{0,50}\b(?:refund|rebate|kicker|stimulus|relief|settlement|compensation|subsidy|forgiveness|grants?|loans?|funding)\b/i.test(t) ? 2 : 0, "refund"],
    ["Family member with a new number", "bad", "Call the number you already have for them before doing anything.", t =>
      PARENT.test(t) && /\b(?:this is my (?:new|temporary|temp) (?:number|phone|cell)|(?:my|i) .{0,20}\b(?:lost|broke|broken|dropped|cracked|smashed|new)\b.{0,20}\b(?:phone|number|cell)|new (?:phone|number|cell)\b.{0,60}\b(?:old (?:one|phone|number)|broke\w*|lost|delete)|using (?:a|my|another) .{0,15}(?:phone|number)|my phone (?:is |got |fell|broke)|(?:save|delete) (?:this|my (?:new|old)) number|(?:can'?t (?:call|talk)|mic|speaker|camera) .{0,20}(?:broken?|broke|right now|not working|because))\b/i.test(t) ? (/\b(?:pay\w*|money|bill|rent|transfer|zelle|venmo|cash ?app|loan|send|help me|favou?r)\b/i.test(t) ? 5 : 3) : 0],
    ["Emergency that needs money fast", "bad", "Hang up or stop replying, then call your family member on the number you already have.", t =>
      has(t, /\b(?:accident|jail|bail|arrested|hospital|stranded|kidnap\w*|public defender|bond)\b/i, /\b(?:money|cash|zelle|venmo|cash ?app|gift cards?|wire|bail|bitcoin)\b|\$\s?\d/i, /\b(?:grand(?:ma|pa|son|daughter|child)|mom|dad|son|daughter|nephew|niece|family|don'?t tell|please help)\b/i) ? 3 : 0],
    ["Threatens to expose you", "bad", "Don't pay, and don't reply. Save the messages and report it at ic3.gov. You aren't the one who did something wrong.", t =>
      has(t, /\b(?:recorded|footage|webcam|your camera|your contacts|browsing history|intimate|nudes?|explicit|private (?:photos?|videos?|pictures?))\b/i, /\b(?:pay|bitcoin|btc|send|\$\s?\d|money)\b/i, /\b(?:share|send|leak|post|expose|publish|release|everyone|friends|family)\b/i) && /\b(?:i|we) (?:have|will|recorded|hacked|got|gained|know)\b/i.test(t) ? (BLACKMAIL.filter(re => re.test(t)).length > 3 ? 5 : 4) : 0],
    ["Job offer out of nowhere", "warn", "Look the company up yourself and apply on its own site. Real employers don't hire by text.", t => {
      const job = /\b(?:part[- ]time|remote|work(?:ing)? from home|online|flexible|side)\b.{0,30}\b(?:jobs?|positions?|work|data entry|opportunit\w+|roles?|gig|income|tasks?|assistants?|reviewers?|evaluators?|workers?)\b|\bwork part[- ]time\b|\bdata entry\b.{0,20}\bhome\b|\b(?:hiring|hire|vacanc\w+)\b.{0,60}\b(?:work from home|part[- ]time|freelance)\b|\b(?:personal|virtual) assistant\b|\b(?:mystery|secret) shopper\b|\b(?:earn|paid|pays?|make)\b.{0,60}\b(?:reviewing|rating|liking|boosting|subscribing|watching videos)\b|\$\s?\d+ (?:per|a|for each|each) (?:review|like|task|rating|video|click|follow)\b/i.test(t);
      if (!job || !/(?:\$\s?\d|\bno experience\b|\brecruit\w+\b|\bhiring\b|\bwhatsapp\b|\btelegram\b|\bearn\b|\bselected\b|\bbusy\b)/i.test(t)) return 0;
      const signs = [/\bno experience\b/i, /\bno interview\b/i, /\b(?:send|mail) (?:you )?a check\b/i, /\b(?:found|saw|came across) your (?:resume|profile|cv)\b/i, /\b(?:whatsapp|telegram)\b/i, /\$\s?\d[\d,]*(?:\s?-\s?\$?\d[\d,]*)?\s?(?:(?:per|a|\/|each|every)\s?(?:day|week)|daily|weekly)\b|\b(?:daily|weekly) (?:pay|income|earnings)\b|\bpaid (?:daily|weekly)\b/i,
        /\b(?:rating|reviewing|liking|boosting|optimi[sz]ing)\b.{0,20}\b(?:hotels?|products?|apps?|videos?|music|restaurants?|movies)\b|\btask (?:role|job|work)\b|\bdata optimi[sz]ation\b/i, /\b(?:personal assistant|mystery shopper|secret shopper)\b/i, /\b\d+(?:\s?-\s?\d+)? ?(?:minutes?|mins?|hours?) (?:a|per|each) day\b/i, /\b(?:easy|simple)\b/i].filter(r => r.test(t)).length;
      return signs > 1 ? 4 : signs ? 2 : 1;
    }],
    ["Sends a check and wants some back", "bad", "It can take weeks for a bank to find out a check is fake. Then you may have to pay the bank back.", t =>
      /\b(?:overpa(?:y|id|yment)|(?:send|return|refund|wire|zelle)\b.{0,25}\b(?:the )?(?:difference|extra|remaining|remainder|excess)|(?:deposit|cash) (?:the|this|my|a|it)\b.{0,12}(?:check|and (?:send|transfer|forward|wire|buy))|cashier'?s check|certified check|(?:send|mail) you a check)\b/i.test(t) && /\b(?:check|cheque)\b/i.test(t) && /\b(?:send|return|refund|wire|zelle|mover|shipper|gift cards?|difference|installer|equipment)\b/i.test(t) && /\b(?:extra|difference|mover|vendor|installer|equipment|cover|rest|remaining|overpa\w+|pick ?up|weekly|per week|deposit it|zelle|wire)\b/i.test(t)
        ? (/\b(?:send|return|refund|wire|zelle|pay|give|forward)\b.{0,40}\b(?:extra|difference|remaining|remainder|excess|rest|overpayment|funds|money|vendor)\b/i.test(t) ? 4 : 3) : 0],
    ["Asks you to keep quiet", "warn", "Secrecy keeps you away from the people who would spot the scam.", t =>
      /\bkeep (?:this|it) (?:between (?:us|you and me)|confidential|secret|quiet|private|to yourself)\b|\btell no ?-?one\b|\b(?:don'?t|do not) (?:tell|mention|discuss) (?:this|it|anyone|anybody|your|mom|dad)\b/i.test(t)
        ? (/\$\s?\d|\b(?:money|pay\w*|gift|wire|cash|bank|bail|cards?|transfer|bitcoin|codes?)\b/i.test(t) ? 2 : 1) : 0],
    ["Says they can't talk", "warn", "It stops you from checking by phone, which is the best way to check.", t =>
      /\b(?:don'?t|do not) call\b|\b(?:can'?t|cannot|unable to) (?:talk|take (?:any )?calls?)\b|\bno calls?\b|\btext only\b|\bin (?:a|back[- ]to[- ]back) (?:meetings?|conference)\b/i.test(t) ? 1 : 0],
    ["Payment details have changed", "bad", "Switching bank details by message is how invoice and payroll fraud works. Confirm by calling a number you already have.", t =>
      (/\b(?:urgent\w*|asap|immediately|today|right away|(?:can'?t|cannot|unable to|don'?t|do not) (?:talk|call|take (?:any )?calls?)|confidential)\b/i.test(t) ? 4 : 3) * +(
      /\b(?:our|the|my|this|these|note)(?: \w+)? (?:new|updated|revised|changed) (?:bank(?:ing)?|account|payment|wire|ach|remittance|routing) (?:details|info\w*|instructions|number|account)\b/i.test(t)
      || /\b(?:bank(?:ing)?|payment|account|remittance|wire|ach|routing) (?:\w+ )?(?:details|info\w*|instructions|number)\b(?!.{0,12}\b(?:not|never|haven'?t|hasn'?t)\b).{0,20}\b(?:ha(?:s|ve) (?:been )?(?:changed|updated)|changed|are new|is new)\b/i.test(t)
      || /\b(?:pay\w*|remit|transfer|wire|deposit|funds)\b.{0,40}\b(?:to|into) (?:the|this|our|my|a) new (?:bank |checking |business )?(?:account|bank)\b/i.test(t)
      || /\bnew (?:zelle|venmo|cash ?app|paypal|bank|payment) (?:account|number|handle|info\w*|details)\b/i.test(t) && /\b(?:send|pay\w*|rent|invoice|deposit)\b/i.test(t)
      || /\b(?:use|pay to|send (?:it |them )?to) (?:this|the|our) new (?:one|account)\b/i.test(t) && /\b(?:routing|account|bank|payment)\b/i.test(t)
      || /\b(?:switched|changed|changing) (?:our )?banks?\b/i.test(t) || /\b(?:change|update|switch)\b.{0,20}\bdirect deposit\b/i.test(t))],
    ["Wants you to call about a charge", "bad", "Fake receipts hope you will call and hand over card details or access to your computer. Look the number up yourself.", t =>
      PHONE.test(t) && /\b(?:call|contact|dial|phone|reach|speak (?:with|to)|talk to|get in touch)\b/i.test(t) && /\b(?:to (?:cancel|dispute|stop|refund)|(?:don'?t|do not) recogni[sz]e|did(?:n'?t| not) (?:authori[sz]e|make|place|recogni[sz]e|request)|was(?:n'?t| not) you|not (?:you|yours)\b|for a refund|unauthori[sz]ed|auto-?renew\w*|renew(?:ed|al)|(?:been|be|was|were) charged|debited|infected|virus|trojan|spyware|malware|hacked)/i.test(t) && !/\bappointment|reschedul\w+|reservation|table for/i.test(t) && /\$\s?\d|\b(?:charg\w+|payment|purchase|order|invoice|subscription|renew\w*|refund|transaction|debit\w*|account|virus|trojan|spyware|malware|hacked|infected|unauthori[sz]ed|withdrawal)\b/i.test(t) ? 3 : 0],
    ["Looks like a fake renewal receipt", "warn", "Antivirus and tech-support renewals you don't remember buying are a very common fake.", t =>
      has(t, /\b(?:norton|mcafee|geek squad|webroot|windows defender|antivirus|tech(?:nical)? support|lifelock)\b/i, /\b(?:renew\w*|charged|auto[- ]?debit|invoice|subscription|receipt)\b/i, PHONE) ? 2 : 0],
    ["Moves you to another app", "warn", "Scammers shift to WhatsApp or Telegram to get away from spam reporting.", t =>
      /\b(?:add|text|message|contact|chat|reach|write|join|continue|switch|move|talk)\b.{0,40}\b(?:whatsapp|telegram|signal)\b/i.test(t) ? 1 : 0],
    ["Carries a risky attachment", "warn", "That file type can run code. Don't open it unless you were expecting it and have checked with the sender.", t =>
      /\b[\w()-]{1,60}\.(?:pdf|docx?|xlsx?|jpe?g|png|txt)\.(?:exe|scr|js|html?|zip|iso|lnk)\b/i.test(t) ? 4
        : /\b[\w()-]{1,60}\.(?:exe|scr|vbs|wsf|iso|img|lnk|hta|bat|cmd|ps1|jar|xlsm|docm)\b/i.test(t) ? 3
        : /\battach\w*\b/i.test(t) && /\b[\w()-]{1,60}\.(?:html?|zip|rar|7z)\b/i.test(t) ? 2 : 0],
    ["Hidden characters inside words", "bad", "Invisible characters split the words so spam filters can't read them.", (t, s, raw) =>
      /[a-z][\u200b-\u200d\u2060\ufeff]+[a-z]/i.test(raw) || /[\u202d\u202e]/.test(raw) ? 3 : 0],
    ["Look-alike letters in the wording", "bad", "Letters from another alphabet are mixed into English words to dodge filters.", (t, s, raw) =>
      /\b(?:I(?:ink|ogin|ocked|oan|ogged|icen[cs]e)|c[I1]ick|paypaI|emaiI|maiI)\b/.test(raw) || raw.split(/\s+/).some(w => !/[./]/.test(w) && /[a-z][\u0370-\u052f]|[\u0370-\u052f][a-z]/i.test(w)) ? 3 : 0],
    ["Dots inside words", "bad", "The dots break up the words so spam filters can't read them.", (t, s, raw) => {
      const common = /^(?:you|your|yours|payment|received|receive|thank|thanks|here|reward|claim|account|verify|update|click|refund|prize|winner|package|delivery|bank|urgent)$/i;
      return undot(raw) !== raw || (raw.match(/\b[a-z]{1,7}\.[a-z]{1,7}\b/gi) || []).filter(w => common.test(w.replace(".", ""))).length > 1 ? 3 : 0;
    }],
    ["Styled letters", "warn", "Special fonts in a text or email are often there to slip past spam filters.", (t, s, raw) =>
      (raw.match(/[\u{1d400}-\u{1d7ff}\uff21-\uff5a]/gu) || []).length >= 5 ? 2 : 0],
  ];
  /* Spanish. Read with accents removed and in lower case, so "código" is "codigo". Fewer rules than English, for the most common stories. */
  const NO_ES = /\b(?:no|nunca|jamas|nadie|ningun\w*|sin)\b[^.;!?]{0,45}$/;
  const pide = (t, re) => [...t.matchAll(new RegExp(re.source, "g"))].some(m => !NO_ES.test(t.slice(Math.max(0, m.index - 50), m.index)));
  const PAGA = /\b(?:pag\w+|dinero|deposit\w+|transfer\w+|zelle|venmo|cash ?app|efectivo|bitcoin|tarjetas? (?:de regalo|prepagad\w*)|fianza)\b|\$\s?\d/;
  const RULES_ES = [
    ["Package problem (in Spanish)", "warn", "Surprise delivery problems are a common hook. Look the package up in the carrier's own app.", t =>
      /\b(?:paquetes?|envios?|encomiendas?|correos)\b/.test(t) && /\b(?:no pudo|no se pudo|retenid\w+|pendiente|direccion (?:incompleta|incorrecta)|aduanas?|devuelt\w+|actualic\w+|confirm\w+)\b/.test(t) && /\b(?:actualic\w+|confirm\w+|pag\w+|enlace|haga clic|datos|https?)\b/.test(t) ? (/\bpag\w+/.test(t) ? 4 : 3) : 0],
    ["Family member with a new number (in Spanish)", "bad", "Call the number you already have for them before doing anything.", t =>
      /\b(?:mama|mami|papa|papi|abuel\w+|tia|tio|hij[oa])\b/.test(t) && /\b(?:numero nuevo|nuevo numero|otro numero|de este numero|se me (?:rompio|cayo|perdio|dano|descompuso)|perdi (?:el|mi) (?:celular|telefono|cel))\b/.test(t) ? (PAGA.test(t) || /\bayud\w+/.test(t) ? 5 : 3) : 0],
    ["Family emergency that needs money (in Spanish)", "bad", "Hang up or stop replying, then call your family member on the number you already have.", t =>
      /\b(?:accidente|carcel|preso|detenid\w+|arrestad\w+|hospital|fianza|secuestr\w+)\b/.test(t) && /\b(?:abuel\w+|mama|papa|papas|hij[oa]|niet[oa]|sobrin[oa]|no le digas|no les digas)\b/.test(t) && PAGA.test(t) ? 5 : 0],
    ["Account locked or strange charge (in Spanish)", "warn", "Banks do send alerts, and scammers copy them. Call the number on your card, not the one in the message.", t =>
      /\b(?:cuenta|tarjeta|acceso)\b.{0,60}\b(?:suspendid\w+|bloquead\w+|limitad\w+|cancelad\w+|desactivad\w+|restringid\w+)\b|\b(?:compra|cargo|retiro|transferencia) (?:de|por) \$|\bactividad (?:sospechosa|inusual)\b/.test(t) && /\b(?:llame|verifi\w+|haga clic|enlace|ingrese|confirm\w+|actualic\w+|oprima|marque)\b|https?/.test(t) ? 3 : 0],
    ["Your Social Security number is suspended (in Spanish)", "bad", "Social Security numbers don't get suspended. Hang up or delete it.", t =>
      /\bseguro social\b.{0,50}\b(?:suspendid\w+|bloquead\w+|cancelad\w+)\b/.test(t) ? 5 : 0],
    ["You won something (in Spanish)", "warn", "If you didn't enter, you didn't win. Real prizes don't cost anything to collect.", t =>
      /\b(?:ha(?:s)? ganado|es (?:el|la) ganador\w*|ganador\w* de|premio|sorteo)\b/.test(t) && /\b(?:reclam\w+|impuestos?|comision|cobrar|para recibir)\b/.test(t) ? (PAGA.test(t) ? 4 : 2) : 0],
    ["Threat from police or immigration (in Spanish)", "bad", "Police and immigration offices don't take payments or settle cases by phone or text. Hang up, and call a lawyer you trust.", t =>
      /\b(?:inmigracion|migracion|ice|uscis|policia|sheriff|fbi|irs|corte|juez|oficial)\b/.test(t) && /\b(?:orden de (?:arresto|deportacion)|arrest\w+|deport\w+|deten\w+|demanda|cargos|multa|fianza)\b/.test(t) && (PAGA.test(t) || /\b(?:llame|marque|oprima)\b/.test(t)) ? 5 : 0],
    ["Promises immigration papers (in Spanish)", "bad", "Nobody can guarantee papers. Only a lawyer or a DOJ-accredited representative can help you. A \"notario\" is not a lawyer in the US.", t =>
      /\b(?:residencia|green card|permiso de trabajo|papeles|visa|ciudadania)\b/.test(t) && /\b(?:garantiz\w+|asegurad\w+|sin (?:cita|examen|entrevista))\b/.test(t) ? 4 : 0],
    ["Threatens to cut off your service (in Spanish)", "bad", "Utilities send notices well ahead and never demand payment in minutes. Call the number on your bill.", t =>
      /\b(?:cortar\w*|corte|cortado|suspender\w*|desconect\w+|interrump\w+)\b/.test(t) && /\b(?:luz|electricidad|agua|gas|servicio|energia)\b/.test(t) && /\bpag\w+/.test(t) ? 4 : 0],
    ["Wants gift cards or prepaid cards (in Spanish)", "bad", "No real business, government office or boss collects money this way.", t =>
      pide(t, /\btarjetas? (?:de regalo|prepagad\w+)\b/) && /\b(?:compr\w+|pag\w+|codigos?|envi\w+|mand\w+)\b/.test(t) ? 4 : 0],
    ["Asks for a login or security code (in Spanish)", "bad", "Those codes are only ever for you to type in yourself. Anyone asking for one is trying to get into your account.", t =>
      pide(t, /\b(?:envi\w+|mand\w+|pas\w+|di\w*|dar\w*|reenvi\w+|compart\w+|dig\w+)\b.{0,30}\bcodigo\b.{0,40}\b(?:te llego|le llego|recib\w+|por error)\b|\bcodigo\b.{0,60}\b(?:me (?:lo|la) (?:puedes|puede|pasas|pasa|mandas|manda|das|da|envias|envia)|(?:pasar|mandar|enviar|dar|decir)(?:me|melo)|pasamelo|mandamelo|enviamelo|dimelo|digamelo)\b/) ? 4 : 0],
    ["Asks for private details (in Spanish)", "warn", "Passwords, card numbers and Social Security numbers should only go into a site you opened yourself.", t =>
      pide(t, /\b(?:confirm\w+|verifi\w+|actualic\w+|envi\w+|proporcion\w+|mand\w+|necesit\w+)\b.{0,45}\b(?:contrasena|seguro social|numero de (?:cuenta|tarjeta)|datos (?:bancarios|personales)|pin|identificacion|identidad)\b/) ? 2 : 0],
    ["Unpaid toll or fine (in Spanish)", "warn", "Fake toll texts go out to huge lists of numbers. Oregon's transportation department says it has no toll program.", t =>
      /\b(?:peajes?|multa de (?:transito|trafico))\b/.test(t) && /\b(?:pag\w+|pendiente|deuda|adeud\w+|vencid\w+)\b/.test(t) ? 3 : 0],
    ["Job offer out of nowhere (in Spanish)", "warn", "Look the company up yourself and apply on its own site. Real employers don't hire by text.", t =>
      /\b(?:trabaj\w+|empleo|gane|ganar)\b/.test(t) && /\b(?:desde (?:su |tu )?casa|en linea|sin experiencia|no necesita experiencia|me gusta a)\b/.test(t) && /\$\s?\d|\b(?:whatsapp|telegram)\b/.test(t) ? 4 : 0],
    ["Loan with no questions asked (in Spanish)", "warn", "Real lenders check your credit and never ask for a fee up front.", t =>
      /\bprestamos?\b/.test(t) && /\b(?:aprobad\w+|sin (?:revisar|verificar|revision|verificacion|buro))\b/.test(t) ? (/\bpag\w+/.test(t) ? 4 : 3) : 0],
    ["Wants to control your device (in Spanish)", "bad", "Remote-access apps let a stranger see and use your computer or phone.", t =>
      pide(t, /\b(?:descarg\w+|instal\w+|abra|baj\w+)\b.{0,30}\b(?:anydesk|teamviewer|ultraviewer|quick assist|aplicacion de soporte)\b/) ? 4 : 0],
    ["Rushes you (in Spanish)", "warn", "Pressure to act now leaves no time to check.", t =>
      /\b(?:urgente|me urge|de inmediato|inmediatamente|ahora mismo|en las proximas \d+|en \d+ minutos|en una hora|ultimo aviso|aviso final)\b/.test(t) ? 1 : 0],
  ];

  /* ---------- Who sent it ---------- */

  const FREE_MAIL = /^(?:gmail|googlemail|yahoo|ymail|hotmail|outlook|aol|icloud|live|msn|proton|protonmail|gmx|mail|zoho|yandex|tutanota)\.(?:com|net|me|org)$/;
  // Country codes that turn up most in reported scam texts. +1 is the US and Canada, apart from the islands listed.
  const PLACES = { "44": "the UK", "63": "the Philippines", "91": "India", "92": "Pakistan", "234": "Nigeria", "233": "Ghana", "225": "Ivory Coast", "212": "Morocco", "27": "South Africa",
    "86": "China", "852": "Hong Kong", "62": "Indonesia", "60": "Malaysia", "84": "Vietnam", "855": "Cambodia", "95": "Myanmar", "856": "Laos", "880": "Bangladesh", "52": "Mexico", "1876": "Jamaica", "1809": "the Dominican Republic", "1829": "the Dominican Republic", "1849": "the Dominican Republic" };
  const ROLE = /support|service|help|billing|alerts?|security|verif|delivery|refund|dept|department|team|customer|care|notice|info|admin|receipts?|invoice|hr\b|payroll|official|account/i;

  // Pulls out the sender from the box, or from a first line like "From: ..." or "+63 917 ...".
  function readSender(raw, from) {
    let x = String(from || "").trim().slice(0, 200), rest = raw;
    if (!x) {
      const first = /^\s*(?:(?:from|de|sender)\s*:\s*([^\n]{3,160})(?:\n|$)|(\+\d[\d ().-]{7,20}\d)\s*(?::|\n))/i.exec(raw);
      if (!first) return null;
      x = (first[1] || first[2]).trim(); rest = raw.slice(first[0].length);
      if (first[1] && !/@|\+?\d[\d ().-]{5,}/.test(x)) return null;                                     // "From: Dana" says nothing
    }
    const mail = /([\w.+-]{1,64})@((?:[\w-]{1,63}\.){1,8}[a-z]{2,24})/i.exec(x);
    if (mail) return { type: "email", shown: mail[0], name: x.slice(0, mail.index).replace(/[<"'(]+\s*$/, "").trim(), user: mail[1], host: mail[2].toLowerCase(), rest };
    const digits = x.replace(/[^\d+]/g, "");
    if (/^\+?\d{5,15}$/.test(digits)) {
      const intl = digits.startsWith("+") ? digits.slice(1) : digits.startsWith("011") ? digits.slice(3) : "";
      const place = intl && Object.keys(PLACES).sort((a, b) => b.length - a.length).find(c => intl.startsWith(c));
      return { type: "phone", shown: x, abroad: !!intl && (intl[0] !== "1" || !!place), place: place ? PLACES[place] : "another country", rest };
    }
    return null;
  }

  // Which company a sender's own name or address borrows: "Amazon Billing <amz77@hotmail.com>", "usps.delivery.help@gmail.com".
  function borrowedBySender(x) {
    const bits = x.user.toLowerCase().split(/[^a-z]+/).filter(Boolean), joined = bits.join("");
    return BRANDS.find(b => {
      const own = PEOPLE.test(b.label) || b.tokens[0].word;                                              // could be someone's surname, or an ordinary word
      if (b.say.test(x.name) && (!own || ROLE.test(x.name))) return true;
      return b.tokens.some(({ t }) => t.length > 2 && (bits.includes(t) || !own && t.length > 4 && joined.includes(t)) && (ROLE.test(x.user) || !own && t.length > 5));
    });
  }

  function judgeSender(x, words, all) {
    const add = (weight, level, title, detail) => all.push({ weight, level, title, detail }), plain = b => b.label.replace(/^the /, "");
    if (x.type === "email") {
      if (!FREE_MAIL.test(x.host)) return;                                                                // company addresses are judged with the links
      const b = borrowedBySender(x) || claimed(words)[0] || (/\b(?:hiring|billing|fraud|security|customer (?:service|care)|support|account) (?:department|team|office|center)\b/i.test(words) && BRANDS.find(y => y.say.test(words)));
      if (b) add(5, "bad", `A real ${plain(b)} email wouldn't come from ${x.host}`, `Anyone can open a free ${x.host} account under any name. ${b.label.replace(/^the /, "The ")} uses ${b.domains[0]}.`);
      return;
    }
    if (!x.abroad) return;
    const b = claimed(words)[0] || BRANDS.find(y => !PEOPLE.test(y.label) && new RegExp(`^\\W{0,3}(?:hello\\W+|hi\\W+)?(?:this is |from )?(?:the )?(?:oregon )?(?:${y.say.source.replace(/\\b/g, "")})(?!\\w)`, "i").test(words) && /\b(?:reply|respond|write|contact|speak|call|account|notice|team|customer|details)\b/i.test(words));
    if (b) add(5, "bad", `Says it's ${b.label}, but the number is from ${x.place}`, "US companies and agencies don't text you from numbers in other countries.");
    else add(1, "warn", `The number is from ${x.place}`, "That's normal if you know someone there. If you don't, don't reply.");
  }

  /* ---------- What the link lookup found ---------- */

  const isHosted = host => HOSTED.some(h => under(host, h));
  const daysSince = (day, now = Date.now()) => Math.max(0, Math.floor((now - Date.parse(day)) / 86400000));
  const howOld = d => d < 1 ? "today" : d < 2 ? "1 day old" : d < 60 ? d + " days old" : d < 730 ? Math.round(d / 30.4) + " months old" : Math.max(2, Math.floor(d / 365.25)) + " years old";
  const longDay = day => new Date(day + "T12:00:00Z").toLocaleDateString("en-US", { year: "numeric", month: "long", day: "numeric", timeZone: "UTC" });

  function siteFindings(x, now) {
    const out = [], add = (weight, level, title, detail) => out.push({ weight, level, title, detail, site: x.host });
    if (x.short) {
      const u = web(parse(x.to || ""));
      add(u ? 0 : 1, u ? "info" : "warn", u ? "Where the short link goes" : "The short link won't say where it goes", u ? `It opens ${u.hostname}. That's checked here too.` : "It may be turned off, or built to hide its target. Don't open it to find out.");
      return out;
    }
    const who = (x.lists || []).map(n => n === "google" ? "Google" : "Cloudflare");
    if (who.length) add(5, "bad", "On a list of dangerous sites", `${who.join(" and ")} ${who.length > 1 ? "list" : "lists"} ${x.host} as a suspected scam or malware site. Lists can be wrong, but don't open it.`);
    else if (x.exists === false) add(2, "warn", "This website isn't there", "It may have been taken down, which often happens to scam sites once they're reported. Or the address has a typo.");
    if (isHosted(x.host)) add(0, "info", "Its age can't be checked", "It's a page on a free service, so there's no record of when this page was made.");
    else if (x.registered) {
      const d = daysSince(x.registered, now), old = howOld(d), when = `Registered ${longDay(x.registered)}.`;
      if (d < 30) add(3, "bad", d < 1 ? "This website was registered today" : `This website is only ${old}`, `${when} Many scam sites are brand new, because they get shut down fast. A company you already know would have had its site for years.`);
      else if (d < 180) add(2, "warn", `This website is only ${old}`, `${when} That fits a new business, but it's also common for scam sites.`);
      else if (d < 365) add(1, "warn", `This website is ${old}`, `${when} That's fairly new.`);
      else add(0, "info", `This website is ${old}`, `${when} That's a better sign than a new site, but it doesn't prove it's safe. Old sites get hacked or resold.`);
    } else if (x.exists !== false) add(0, "info", "Couldn't find out how old it is", "Some website endings don't publish it.");
    if (!who.length && x.exists !== false) {
      if (x.checked?.length) add(0, "info", "Not on a list of dangerous sites", "New scam sites usually aren't listed yet, so this doesn't clear it.");
      else add(0, "info", "Couldn't check the danger list", "That part of the lookup didn't answer.");
    }
    return out;
  }

  /* ---------- The three questions ---------- */

  // What the person tells us about the message. Their answers can raise a result, never lower it.
  function context(verdict, a = {}) {
    const findings = [], yes = [a.first, a.wants, a.rush].filter(x => x === true).length;
    if (a.first) findings.push({ weight: 2, level: "warn", title: "They contacted you first", detail: "Most scams start this way. Reach them yourself, using a number or site you already have." });
    if (a.wants) findings.push({ weight: 2, level: "warn", title: "They want something from you", detail: "Money, a code, a password or a click is what every scam is after in the end." });
    if (a.rush) findings.push({ weight: 2, level: "warn", title: "They're rushing you or want it kept quiet", detail: "That keeps you from checking. Someone honest can wait while you make a call." });
    const raised = yes === 3 || yes === 2 && a.wants && verdict !== "clear" ? "scam" : yes === 2 ? "suspicious" : "clear";
    return { verdict: RANK[raised] > RANK[verdict] ? raised : verdict, findings: yes > 1 ? findings : [], yes };
  }

  function OREGON_TOLL(t) {
    return /\b(?:oregon|odot|dmv)\b/i.test(t) && /\btolls?\b/i.test(t) && /\b(?:unpaid|outstanding|overdue|past[- ]due|balance|invoice|violation|owe|payment)\b/i.test(t)
      && !/\b(?:no|doesn'?t have|does not have|without) (?:a |any )?tolls?\b|\bhood river\b|\bcascade locks\b|\bbridge of the gods\b|\bbreeze ?by\b/i.test(t);
  }

  // Which company does the message say it's from? Being mentioned is not enough.
  const TITLE = "(?:\\s+(?:bank|alerts?|fraud|dept|department|security|support|team|customer|care|services?|notices?|notification|info|msg|message|delivery|online|express|rewards|mobile|wireless|toll|card|final|reminder|warning|update|credit|union|center|package|account|billing|verification|help ?desk|hold))";
  const PEOPLE = /^(?:Chase|Norton|Target|Discover|Steam|Discord|Uber|Hulu|Kraken)$/;       // also people's names or everyday words
  // "C.H.A.S.E." back to "CHASE". Four letters or fewer could be a real abbreviation, like U.S.P.S.
  const undot = s => s.replace(/\b(?:[A-Za-z]\.){4,}[A-Za-z]?\b\.?/g, m => m.replace(/\./g, ""));
  function claimed(raw) {
    raw = undot(raw).replace(/_/g, " ");
    const alarm = /\b(?:verif\w+|updated|billpay|tap|validation|security update|log ?in to|required|approve|dispute\w*|withdrawn|hold|payee|authenticat\w+|resolve|review|confirm\w*|confirm|update|suspend\w*|lock\w*|limit\w*|restrict\w*|unusual|suspicious|problem|issue|hold|unpaid|declined|failed|expire\w*|restore|claim|refund|due|avoid|immediate\w*|waiting|pending|redeliver\w*|address|fee)\b/i.test(raw);
    const money = /\b(?:accounts?|cards?|bank\w*|transaction|fraud\w*|charged?|statement|debit|sign.?in|log.?in|subscription|renew\w*|password)\b/i.test(raw);
    const titled = raw.replace(/\b[A-Z]{4,}\b/g, w => w[0] + w.slice(1).toLowerCase());       // "APPLE" as "Apple"
    return BRANDS.filter(b => {
      if (!b.say.test(raw) && !b.say.test(titled)) return false;
      const S = `(?:${b.say.source.replace(/\\b/g, "")})`, name = PEOPLE.test(b.label);
      const line = new RegExp(`(?:^|[\\n.!?]\\s*)[\\[(<*"]?\\s*(?:from:?\\s*|frm:?\\s*)?${S}[\\])]?${TITLE}{0,4}\\s*[:|\\]>${name ? "" : "-"}]`, "im");
      if ((!name || money) && line.test(raw)) return true;
      if (new RegExp(`^\\W{0,3}${S},? (?:your|you|we)\\b`, "i").test(raw)) return true;
      if ((alarm || money) && new RegExp(`^(?:\\W{0,4}|(?:\\W{0,3}(?:dear|hi|hello|your|free|from|fr|frm|online|alert|notice|important|urgent|attn|attention|reminder|free ?msg|msg)\\W{1,4}){1,3})${S}(?!\\w)`, "i").test(raw)) return true;
      if (new RegExp(`\\b(?:this is|here from|calling from|on behalf of|message from|alert from|notice from) (?:the )?(?:oregon )?${S}${name ? TITLE : ""}`, "i").test(raw)) return true;
      if (new RegExp(`${S}${TITLE.replace("package|account|", "")}\\b`, "i").test(raw) && (alarm || money)) return true;
      return alarm && new RegExp(`\\byour (?:\\w+ )?${S} (?:\\w+ )?(?:account|card|package|parcel|order|delivery|shipment|subscription|membership|id|password|payment|profile|wallet|bill|statement|refund|benefits?|page|business)\\b`, "i").test(raw);
    });
  }

  /* ---------- Languages ---------- */

  const ENGLISH = set("the and you your to for is of in on at we our this that with from or be are it if have by please will can i my me was has not do as an a click pay hi hello");
  const SPANISH = set(`el la los las de del que su sus tu tus te se le les lo me mi mis yo soy para por con una un unos esta este estas ha he sido usted haga clic aqui cuenta paquete enlace favor
    pago pague pagar tarifa en es y nuestro nuestra entrega direccion mensaje urgente gracias hola tiene tengo tuve necesito puede puedes hoy mama papa abuela abuelita hijo codigo premio numero trabajo casa no si al
    como mas pero cuando antes desde sin dia dias dolares dinero ganado felicidades somos estamos fue como sobre ya porque quiero ayuda llame llamar envie mande`);
  function isForeign(t) {
    const letters = (t.match(/\p{L}/gu) || []).length;
    if (letters < 12) return false;
    if ((t.match(/[^\p{Script=Latin}\P{L}]/gu) || []).length / letters > 0.4) return true;
    const words = t.toLowerCase().match(/\p{L}+/gu) || [];
    if (words.length < 5) return false;
    const { en, es } = share(words);
    const marked = (t.match(/[^\x00-\x7f\P{L}]/gu) || []).length / letters;     // lots of accents: Vietnamese, French, Polish and so on
    return !looksSpanish(t) && marked > 0.08 && en < 0.1;
  }
  const share = words => ({ en: words.filter(w => ENGLISH.has(w)).length / words.length, es: words.filter(w => SPANISH.has(w)).length / words.length });
  function looksSpanish(t) {
    const words = t.toLowerCase().normalize("NFD").replace(/[\u0300-\u036f]/g, "").match(/[a-z]+/g) || [];
    if (words.length < 3) return false;
    const { en, es } = share(words);
    return es > 0.12 && es > en;
  }

  /* ---------- What to do about it ---------- */

  // Stories with a better first move than "contact the company". Checked in this order; the first match leads.
  const BANKS = /^(?:Chase|Wells Fargo|Bank of America|Capital One|Citi|U\.S\. Bank|American Express|Discover|First Tech|USAA|Navy Federal|PNC|TD Bank|Truist|Regions Bank|Chime|Columbia Bank|.*Credit Union)$/;
  const CARRIERS = /^(?:USPS|UPS|FedEx|DHL)$/;
  const ADVICE = [
    ["child", /^(?:Asks a child to keep a secret|Wants parental controls turned off)/, true, [
      "Don't reply, and don't delete it. Show it to a trusted adult now.",
      "Report it at report.cybertip.org or call 1-800-843-5678.",
      "Then block the sender."]],
    ["blackmail", /^Threatens to expose you/, true, [
      "Don't pay. People who do this often keep going even after they're paid.",
      "Save the messages and the sender's account name, then stop replying.",
      "Report it at tips.fbi.gov or 1-800-225-5324. If anyone under 18 is involved, use report.cybertip.org."]],
    ["family", /^(?:Family member with a new number|Someone with a new number|Emergency that needs money fast|Someone in trouble asks for money|Family emergency that needs money)/, false, [
      "Call your relative or friend at a number you already have. Don't use the number in the message.",
      "If they don't answer, check with another family member or someone who knows them.",
      "Don't send money until you've talked to them yourself, even if the voice or story sounds right."]],
    ["gift", /^Wants (?:gift cards|a prepaid card)/, false, [
      "Don't share the card numbers or a picture of the card.",
      "If it could be real, reach that person or company at a number you already have.",
      "Already shared them? Call the number on the back of the card now and ask for a refund. Keep the card and receipt."]],
    ["check", /^Sends a check/, false, [
      "Don't deposit the check, and don't send any money back.",
      "Already deposited it? Contact your bank right away, and don't spend or send any of it.",
      "Keep the check, the envelope and the messages."]],
    ["code", /^Asks for a login or security code/, false, [
      "Don't share the code with anyone, whatever the reason.",
      "If you didn't ask for a code, open the account's real app or site yourself and change your password."]],
    ["device", /^(?:Wants to control your device|Says your device is infected|Wants to see your screen)/, false, [
      "Don't call, and don't install anything or let anyone connect to your device.",
      "Close the message or page. If a page won't close, restart the device."]],
    ["bank", null, false, [
      "Call the number on the back of your bank card. Don't use a number or link in the message.",
      "Don't move money to \"protect\" it. A real bank won't ask you to."]],
    ["pressure", /^(?:Tells you to move money to keep it safe|Accuses you of a crime)/, false, [
      "Hang up or stop replying. Don't move, withdraw or hand over any money.",
      "Worried it's real? Look up the agency or company yourself, and call the number you find."]],
    ["package", /^Package problem/, false, [
      "Open the carrier's official app or website yourself and look up the tracking number there.",
      "Not expecting a package? Leave it alone."]],
  ];
  function adviceFor(findings, names, text) {
    const strong = findings.filter(f => f.weight > 1), hits = ADVICE.filter(([id, re]) =>
      id === "bank" ? strong.length && (names.some(n => BANKS.test(n)) || /\b(?:your|the) (?:bank|credit union)\b.{0,60}\b(?:fraud|security|department|account)\b|\bbank'?s? (?:fraud|security)\b/i.test(text))
      : strong.some(f => re.test(f.title)) || id === "package" && strong.length && names.some(n => CARRIERS.test(n)));
    if (!hits.length) return null;
    const [[id, , keep, steps], also] = hits;
    // A second story adds only its first step: "it's your grandson, buy gift cards".
    return { id, keep, steps: also && !keep && also[0] !== "pressure" ? [...steps.slice(0, 2), also[3][0]] : steps.slice() };
  }

  /* ---------- Putting it together ---------- */

  // Weak hints together never count for more than one warning.
  const total = list => { const weak = list.filter(f => f.weight === 1).length; return list.reduce((n, f) => n + (f.weight > 1 ? f.weight : 0), 0) + (weak > 2 ? 2 : weak ? 1 : 0); };

  function analyze(input, { from = "", qr = [], sites = [] } = {}) {
    const full = String(input || ""), sender = readSender(full.slice(0, MAX_TEXT), from);
    const codes = (Array.isArray(qr) ? qr : []).slice(0, 5).map(x => String(x).slice(0, 2000)), body = (sender ? sender.rest : full).slice(0, MAX_TEXT);
    const looked = (Array.isArray(sites) ? sites : []).filter(x => x && (typeof x.host === "string" && x.host || x.short)).slice(0, 8);
    const raw = [body, ...codes.filter(c => /^https?:\/\//i.test(c)), ...looked.map(x => x.to).filter(u => web(parse(u || "")))].filter(Boolean).join("\n");
    const { links: found, emails } = extract(raw.replace(INVISIBLE, ""));
    if (sender?.type === "email" && !FREE_MAIL.test(sender.host)) emails.push({ raw: sender.shown, host: sender.host });
    const links = found.slice(0, MAX_LINKS).map(l => checkLink(l)).filter(Boolean);
    // Newsletters send every link through one click counter, so what you see never matches. That's only a trick when a well-known name is shown.
    const uses = {};
    for (const l of links) uses[l.reg] = (uses[l.reg] || 0) + 1;
    for (const l of links) if (l.kind === "unknown" && uses[l.reg] > 4) for (const f of l.findings)
      if (f.title === "Shows one address and opens another" && !brandOf((/^It displays (\S+) but/.exec(f.detail) || [])[1] || "")) Object.assign(f, { weight: 1, level: "warn" });
    const all = links.flatMap(l => l.findings);

    const senders = emails.slice(0, 20).map(e => {
      const u = web(parse("https://" + e.host));
      if (!u) return null;
      const free = /^(gmail|yahoo|hotmail|outlook|aol|icloud|live|msn|proton|protonmail|comcast|me)\.(com|net|me)$/.test(e.host);
      return free ? { kind: "free", host: e.host } : { ...judgeHost(u, e.host, (w, l, t, d) => all.push({ weight: w, level: l, title: t, detail: d }), true), host: e.host };
    }).filter(Boolean);

    // The wording, with web addresses taken out so they aren't read as words.
    const words = wording(raw.replace(INVISIBLE, "")), flat = words.replace(/\s+/g, " ").trim(), long = flat.length > LONG;

    // When every link is genuine, a scary story around it costs you nothing: the click lands on the real site.
    const genuine = links.length > 0 && links.every(l => l.kind === "official") && senders.every(x => x.kind === "official") && !PHONE.test(flat);
    const read = part => {
      const w = long ? wording(part.replace(INVISIBLE, "")) : words, t = long ? w.replace(/\s+/g, " ").trim() : flat, sents = sentences(w), hits = [];
      for (const [title, level, detail, test, group] of RULES) {
        let weight = Number(test(t, sents, part)) || 0;
        if (weight && genuine && SOFT.has(group)) weight = 1;
        if (weight) hits.push({ weight, level: weight < 2 ? "warn" : level, title, detail });
      }
      // Spanish, with the accents taken off.
      if (looksSpanish(t)) {
        const es = t.toLowerCase().normalize("NFD").replace(/[\u0300-\u036f]/g, "");
        for (const [title, level, detail, test] of RULES_ES) { const weight = Number(test(es)) || 0; if (weight) hits.push({ weight: genuine && weight < 4 ? 1 : weight, level: weight < 2 ? "warn" : level, title, detail }); }
      }
      return { hits, words: w, flat: t, raw: part };
    };
    const spanish = looksSpanish(flat), sum = x => total(x.hits), address = () => all.some(f => f.weight > 1 && f.title !== "Shortened link");
    let parts = (long ? passages(raw) : [raw]).map(read), taught = false;
    if (long && parts.some(x => x.hits.length && teaches(x.flat))) {
      const before = Math.max(...parts.map(sum));
      parts = parts.map(x => x.hits.length ? read(unwarned(x.raw)) : x);
      taught = Math.max(...parts.map(sum)) < before;
      if (taught) all.push({ weight: 0, level: "info", title: "Part of it describes how scams work", detail: "Banks, schools and cities send warnings like this. Those sentences didn't count toward the result." });
    }
    const worst = parts.sort((a, b) => sum(b) - sum(a))[0] || { hits: [], words: "", flat: "" };
    // A letter of a page or so may spread one story from top to bottom. What only shows up in the whole of it counts for less.
    if (long && flat.length <= LETTER && !taught) for (const f of read(raw).hits)
      if (f.weight > 2 && !worst.hits.some(x => x.title === f.title && x.weight >= f.weight)) worst.hits = worst.hits.filter(x => x.title !== f.title).concat({ ...f, weight: 2, spread: f.weight > 3 && f.level === "bad" });
    let solid = !long || address();
    all.push(...worst.hits);
    // Company names and links are matched up only where the message introduces itself or makes its pitch.
    const near = long ? words.slice(0, 400) + "\n" + worst.words : words, nearFlat = near.replace(/\s+/g, " ").trim(), before = all.length;
    if (sender) judgeSender(sender, near, all);
    // Several new sites in one message still count once: the newest one.
    const looks = looked.flatMap(x => siteFindings(x)), age = f => /^This website (?:is|was) /.test(f.title), ages = looks.filter(age).sort((a, b) => b.weight - a.weight);
    all.push(...looks.filter(f => !age(f)), ...ages.filter((f, i) => !i || !f.weight && !ages[0].weight));
    for (const c of codes) {
      const u = web(parse(c));
      if (u) all.push({ weight: 1, level: "warn", title: "The QR code opens a website", detail: `It goes to ${u.hostname}. On a sticker, flyer or parking sign, check that nobody stuck a new code over the real one.` });
      else if (/^(?:bitcoin|ethereum|litecoin|solana|tron|usdt):/i.test(c)) all.push({ weight: 4, level: "bad", title: "The QR code sends cryptocurrency", detail: "Scanning it sets up a payment that's very hard to get back." });
    }

    const targets = [...links, ...senders], who = claimed(near);

    // These companies don't text you a number to call about a charge or a threat.
    const caller = who.find(b => /^(?:Amazon|PayPal|Apple|Microsoft|Google|Best Buy|Norton|McAfee|eBay|Walmart|Netflix|Facebook|Coinbase|the IRS|Social Security|Medicare)$/.test(b.label));
    if (caller && PHONE.test(flat) && /\b(?:call|contact|dial|phone|reach)\b/i.test(flat) && !targets.some(x => x.kind === "official" && x.brand === caller) &&
      all.some(f => /^(?:Wants you to call|Threatens a|Claims a problem|Says your device|Looks like a fake|The "if this)/.test(f.title)))
      all.push({ weight: 2, level: "warn", title: `Gives you a phone number in ${caller.label.replace(/^the /, "the ")}'s name`, detail: "Don't call it. Look the number up yourself on the real site, your card or a bill." });

    // Says it's one company, but nothing in it leads to that company.
    if (targets.length) for (const b of who) {
      if (targets.some(x => x.brand === b || x.gov && /^the |^Social|^Medicare/.test(b.label)) || all.some(f => f.weight > 2 && f.title.includes(b.label.replace(/^the /, "")))) continue;
      const x = links.find(l => l.kind !== "official") || senders.find(e => e.kind !== "official");
      if (!x) continue;
      const name = b.label.replace(/^the /, "The ");
      all.push({ weight: 3, level: "bad", title: `Says it's ${b.label}, but the address isn't theirs`,
        detail: x.hidden ? `The link hides where it goes. ${name} uses ${b.domains[0]}.` : `${name} uses ${b.domains[0]}. This one is ${x.reg || x.host}.` });
      break;
    }

    // Works for names that aren't on the list too. Real companies use their plain name, not "spotify-renew".
    const spoken = new Set((nearFlat.toLowerCase().match(/[a-z]{4,}/g) || []));
    for (const l of links) if (l.kind === "unknown" && !all.some(f => f.title.startsWith("Uses the name"))) {
      const pieces = l.reg.split(".")[0].split("-"), named = pieces.find(p => spoken.has(p) && !LURE.has(p)), extra = pieces.filter(p => p !== named && lures(p) > 1);
      if (named && extra.length) { all.push({ weight: 3, level: "bad", title: "Adds sales words to a name", detail: `Companies use their plain name as an address. This one is ${l.reg}.` }); break; }
    }

    // A company asking you to sign, log in or pay would use its own site, not a free page.
    const freebie = links.find(l => l.kind === "unknown" && HOSTED.some(h => under(l.host, h)) || l.kind === "open" && /googleapis|amazonaws|cloudfront|windows\.net|azurewebsites/.test(l.host));
    if (freebie && /\b(?:log ?in|sign ?in|sign the|review and sign|password|payroll|w-?[249]|hr|human resources|handbook|invoice|remittance|account|mailbox|bank|verify|benefits|voice ?mail|card)\b/i.test(nearFlat))
      all.push({ weight: 3, level: "bad", title: "A company would use its own site", detail: `This page sits on ${freebie.host.split(".").slice(-2).join(".")}, where anyone can publish for free.` });

    solid = solid || all.slice(before).some(f => f.weight > 1);

    // Count each kind of finding once, so five plain links don't add up to a scam.
    const byTitle = new Map();
    for (const f of all) if (!byTitle.has(f.title) || byTitle.get(f.title).weight < f.weight) byTitle.set(f.title, f);
    const findings = [...byTitle.values()].sort((a, b) => b.weight - a.weight);
    const score = total(findings);
    // Wording alone has to add up to more in a long email, because there's so much more of it.
    const top = findings[0]?.weight || 0, spread = findings.some(f => f.spread);
    const verdict = (solid ? score >= 5 || top > 3 : score >= 8 || score > 6 && top > 3 || top > 4) ? "scam" : (solid ? score > 1 : score >= 5 || top > 3 || spread) ? "suspicious" : "clear";

    // In a long email that comes out clear, what's left are hints and shouldn't read like warnings.
    if (long && verdict === "clear") for (const f of findings) if (f.weight > 1) Object.assign(f, { weight: 1, level: "warn" });

    const names = [...who, ...targets.map(x => x.brand)].filter(Boolean).map(b => b.label);
    for (const l of links) l.risk = l.findings.reduce((n, f) => n + f.weight, 0);
    links.sort((a, b) => b.risk - a.risk);
    const count = (flat.replace(PHONE, " ").match(/\p{L}{2,}/gu) || []).length;
    return { version: VERSION, verdict, score: total(findings), findings, links, advice: adviceFor(findings, names, flat), cut: full.length > MAX_TEXT, foreign: isForeign(flat), spanish, sender: sender && { type: sender.type, shown: sender.shown },
      thin: !links.length && !emails.length && count < 4, phoneOnly: PHONE.test(flat) && count < 4 && !links.length };
  }

  /* ---------- Before anything is sent to an AI ---------- */

  // Hides card, account and Social Security numbers, passwords and login codes.
  function mask(text) {
    let count = 0;
    const hide = what => { count++; return `[${what} hidden]`; };
    const luhn = d => { let s = 0; [...d].reverse().forEach((c, i) => { let n = +c; if (i % 2) { n *= 2; if (n > 9) n -= 9; } s += n; }); return s % 10 === 0; };
    const out = String(text)
      .replace(/(^|\D)(\d(?:[ -]?\d){12,18})(?!\d)/g, (m, pre, n) => luhn(n.replace(/\D/g, "")) ? pre + hide("card number") : m)
      .replace(/(^|[^\d-])\d{3}[- .]\d{2}[- .]\d{4}(?![\d-])/g, (m, pre) => pre + hide("SSN"))
      .replace(/\b(ssn|social security(?: number| no\.?| #)?)(\W{0,4}(?:is|was)?\W{0,4}(?:\[SSN hidden\],? (?:or|and) )?)(\d{9})(?!\d)/gi, (m, a, b) => a + b + hide("SSN"))
      .replace(/\b((?:account|acct|routing|member|policy|passport|licen[cs]e)(?: ?(?:number|no\.?|num|#))?)(\W{0,4}(?:is|was)?\W{0,4})([A-Z]{0,2}\d{6,17})(?!\d)/gi, (m, a, b) => a + b + hide("number"))
      .replace(/\b(cvv2?|cvc|security code)(\W{0,4}(?:is|was)?\W{0,4})\d{3,4}(?!\d)/gi, (m, a, b) => a + b + hide("card code"))
      .replace(/\b(pass(?:word|code|phrase)|pwd)(\s*[:=]\s*|\s+is:?\s+(?=\S*[\d!@#$%^&*]))(\S{4,64})/gi, (m, a, b) => a + b + hide("password"))
      .replace(/\b((?:code|otp|pin)(?: is|:)?\s{0,2})(\d{4,8})(?!\d)/gi, (m, a) => a + hide("code"));
    return { text: out, count };
  }

  const RANK = Object.assign(Object.create(null), { clear: 0, suspicious: 1, scam: 2 });
  // The AI can raise a result. It can never lower one.
  const combine = (rules, ai) => (RANK[ai] ?? 0) > RANK[rules] ? ai : rules;

  const api = { VERSION, MAX_TEXT, analyze, context, siteFindings, isHosted, mask, combine, registrable, RANK };
  if (typeof module !== "undefined" && module.exports) module.exports = api; else root.ScamChecks = api;
})(typeof self !== "undefined" ? self : this);
