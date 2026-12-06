/* ==========================================================================
   ScamShield AI — Digital Safety Field Guide (static/knowledge.js)
   Structured, searchable educational guide covering SMS DLT headers,
   WhatsApp & UPI scams, Digital Arrest myths, URL anatomy, Email BEC,
   and emergency reporting helplines.
   ========================================================================== */

(function (global) {
  "use strict";

  const FIELD_GUIDE_CHAPTERS = [
    {
      id: "sms_dlt",
      tabLabel: "SMS & DLT Headers",
      title: "SMS Safety & TRAI DLT Header Decoder",
      subtitle: "How to tell an authentic bank/government SMS from a smishing mobile number in 3 seconds.",
      highlights: [
        {
          badge: "-S · Service / Banking",
          tone: "safe",
          heading: "Service Messages (e.g. AX-HDFCBK-S, VM-SBIBNK-S)",
          detail: "Sent by registered banks, telecoms, or utilities for account alerts, OTPs, and balance notifications. The first two letters identify the telecom operator and circle (e.g., AX = Airtel, VM = Vodafone/Vi, JD = Jio)."
        },
        {
          badge: "-T · Transactional",
          tone: "safe",
          heading: "OTP & Critical Alerts (e.g. AD-IRCTC-T)",
          detail: "Reserved strictly for real-time OTPs and banking transaction confirmations."
        },
        {
          badge: "-G · Government",
          tone: "safe",
          heading: "Government & Public Notices (e.g. VK-MYGOV-G)",
          detail: "Used by verified government agencies and emergency advisories."
        },
        {
          badge: "-P · Promotional",
          tone: "caution",
          heading: "Marketing & Offers (e.g. JM-SHOP-P)",
          detail: "Commercial promotions. Legitimate banks do not send urgent KYC suspension threats via promotional or 10-digit personal numbers."
        }
      ],
      redFlags: [
        "10-digit personal mobile numbers (+91 98xxx, +92 xxx) claiming your electricity will be cut tonight at 9:30 PM or your bank KYC is blocked.",
        "Instructions to call back a personal mobile number or download a '.apk' file to update PAN, FASTag, or PM-Kisan details.",
        "Shortened URLs (bit.ly, tinyurl.com, cutt.ly) paired with urgent unpaid toll or parcel redelivery fees."
      ],
      goldenRule: "Authentic banks use registered DLT headers (like AX-HDFCBK-S) and NEVER ask you to call a 10-digit personal mobile number or install an APK."
    },
    {
      id: "whatsapp_upi",
      tabLabel: "WhatsApp & UPI",
      title: "WhatsApp & UPI Golden Rules",
      subtitle: "Defend against UPI Collect PIN traps, malicious APK stealers, account hijacks, and prepaid task scams.",
      highlights: [
        {
          badge: "UPI PIN Rule",
          tone: "critical",
          heading: "UPI PIN Is ONLY for Sending Money — NEVER for Receiving",
          detail: "Scammers pose as marketplace buyers, OLX/Quikr shoppers, or refund agents and send a QR code or UPI Collect request claiming 'enter your PIN to receive ₹8,500'. Entering your UPI PIN ALWAYS debits your account."
        },
        {
          badge: ".APK Malware",
          tone: "critical",
          heading: "Never Install .APK Files Shared Over WhatsApp or SMS",
          detail: "Files like 'Wedding_Invitation.apk', 'SBI_Rewardz.apk', 'RTO_Challan.apk', or 'CustomerSupport.apk' silently read incoming SMS OTPs and drain bank accounts."
        },
        {
          badge: "6-Digit Code",
          tone: "critical",
          heading: "WhatsApp 6-Digit Registration Code Hijack",
          detail: "If a friend or stranger says 'I sent my WhatsApp verification code to your number by mistake, forward the 6-digit code', they are trying to take over YOUR WhatsApp account."
        },
        {
          badge: "Prepaid Task",
          tone: "high_risk",
          heading: "YouTube-Like / Google-Review / VIP Task Scams",
          detail: "Attackers pay ₹150–₹500 for liking videos first to build trust, then demand escalating 'prepaid VIP merchant deposits' that freeze your money."
        }
      ],
      redFlags: [
        "Messages marked 'Forwarded' or 'Forwarded many times' promising free government subsidies, crypto airdrops, or work-from-home task pay.",
        "Unsolicited recruiters messaging from foreign VoIP numbers (+92, +62, +84, +234, +855) offering ₹4,000/day for clicking links.",
        "'Hi Mom/Dad, my phone broke, this is my new WhatsApp number — need urgent transfer today.'"
      ],
      goldenRule: "Never enter a UPI PIN or scan a QR code to receive money, never install .APK files from chat, and enable WhatsApp Two-Step Verification PIN."
    },
    {
      id: "digital_arrest",
      tabLabel: "Digital Arrest",
      title: "\"Digital Arrest\" Myth-Buster",
      subtitle: "Why real Police, CBI, Customs, ED, and Narcotics officers NEVER interrogate or detain citizens on video calls.",
      highlights: [
        {
          badge: "100% Fake Concept",
          tone: "critical",
          heading: "There Is No Such Thing as 'Digital Arrest' Under Law",
          detail: "Indian and international law-enforcement agencies never place citizens under 'house arrest' or 'digital arrest' via WhatsApp, Skype, or Zoom video calls."
        },
        {
          badge: "Common Script",
          tone: "high_risk",
          heading: "The Fake Aadhaar Parcel & Money-Laundering Story",
          detail: "Callers claim a FedEx/DHL parcel linked to your Aadhaar contains drugs or fake passports, then transfer you to a uniformed actor posing as Mumbai Police, CBI, or RBI."
        },
        {
          badge: "Isolation Tactic",
          tone: "critical",
          heading: "Forced Video Monitoring & Secrecy",
          detail: "Attackers threaten immediate arrest if you hang up or tell family members, then pressure you to wire funds to a 'Supreme Court / RBI verification account' for clearance."
        }
      ],
      redFlags: [
        "Video calls from unknown +92 / +91 / VoIP numbers showing actors in police uniforms or fake studio police stations.",
        "Demands to stay on camera continuously, share Aadhaar/bank statements on WhatsApp, or transfer money for 'asset verification' (with a false promise to refund it)."
      ],
      goldenRule: "Hang up immediately. Real police NEVER ask for money transfers over video calls or demand secrecy from your family. Dial 1930 or visit your nearest local police station."
    },
    {
      id: "url_reading",
      tabLabel: "URL Reading 101",
      title: "URL Reading 101: Spotting Lookalikes & Traps",
      subtitle: "Read any link from right to left before clicking — the real owner is always just before the first single slash.",
      highlights: [
        {
          badge: "Subdomain Trap",
          tone: "critical",
          heading: "paypal.com.verify-login.top != paypal.com",
          detail: "Everything before the registered domain is a subdomain controlled by the attacker. Here, the actual owner is 'verify-login.top', NOT PayPal."
        },
        {
          badge: "Homoglyphs",
          tone: "critical",
          heading: "Punycode (xn--) & Leet Typosquats (paypa1, rnicrosoft)",
          detail: "Attackers swap ASCII letters with lookalike digits or Cyrillic characters (like 'а' or 'о'), which browsers encode with 'xn--' in raw URLs."
        },
        {
          badge: "Risky TLDs",
          tone: "high_risk",
          heading: "Abused Extensions (.top, .xyz, .icu, .click, .zip, .tk)",
          detail: "Disposable low-cost TLDs frequently host short-lived credential harvesters pretending to be banks, couriers, or telecom portals."
        },
        {
          badge: "Shorteners & IPs",
          tone: "caution",
          heading: "Masked Destinations (bit.ly, http://192.x.x.x, @user)",
          detail: "Raw IP hosts, '@' userinfo syntax (https://paypal.com@evil.xyz), and URL shorteners hide where a link actually goes."
        }
      ],
      redFlags: [
        "Insecure 'http://' pages asking for passwords, card PINs, or wallet seed phrases.",
        "Official brand names combined with hyphenated panic words (e.g., sbi-kyc-update-alert.xyz)."
      ],
      goldenRule: "Never click login links inside urgent texts or emails. Type the official domain manually or use your own saved bookmark."
    },
    {
      id: "email_bec",
      tabLabel: "Email & BEC",
      title: "Email & Business Email Compromise (BEC) Defense",
      subtitle: "Decode SPF/DKIM/DMARC results, Reply-To redirections, and dangerous double-extension attachments.",
      highlights: [
        {
          badge: "Auth Signals",
          tone: "critical",
          heading: "SPF, DKIM & DMARC Failures",
          detail: "When Authentication-Results shows spf=fail or dmarc=fail, the sending mail server is NOT authorized to send on behalf of the claimed domain."
        },
        {
          badge: "Reply-To Trap",
          tone: "high_risk",
          heading: "Display-Name Spoof & Reply-To Mismatch",
          detail: "Display name says 'CEO David Chen' or 'PayPal Support', while the actual email address is a free webmail account or replies route silently to an unrelated domain."
        },
        {
          badge: "Malware Files",
          tone: "critical",
          heading: "Double Extensions (.pdf.exe, .doc.js, .scr, .iso)",
          detail: "Hidden file extensions disguise executable malware or remote-access scripts as harmless invoices or escrow statements."
        }
      ],
      redFlags: [
        "Sudden vendor bank account changes, urgent wire instructions, or requests to buy gift cards discreetly while the boss is 'in a meeting'.",
        "Any instruction insisting 'handle via email only, do not call to confirm'."
      ],
      goldenRule: "Verify every bank-detail change or urgent payment request using a known, independently saved phone number (Voice Callback Rule)."
    },
    {
      id: "helplines",
      tabLabel: "Emergency Helplines",
      title: "Emergency Helplines & Official Reporting Channels",
      subtitle: "Act within the 'Golden Hour' if money, OTPs, credentials, or remote access were compromised.",
      highlights: [
        {
          badge: "India · 24x7",
          tone: "critical",
          heading: "Dial 1930 & Report at cybercrime.gov.in",
          detail: "Immediately call 1930 (National Cybercrime Helpline) to freeze fraudulent UPI/bank transfers in flight, and file a complaint at cybercrime.gov.in with transaction UTR numbers."
        },
        {
          badge: "Telecom Fraud",
          tone: "high_risk",
          heading: "Sanchar Saathi Chakshu & TRAI DND (1909)",
          detail: "Report suspected fraud calls, smishing SMS, and WhatsApp impersonators at sancharsaathi.gov.in (Chakshu portal) or forward spam SMS to 1909."
        },
        {
          badge: "WhatsApp / Bank",
          tone: "safe",
          heading: "Freeze Cards & Lock Accounts Immediately",
          detail: "Use your bank's official app or helpline on the back of your card to block UPI/cards/netbanking. Enable Two-Step Verification inside WhatsApp Settings -> Account."
        },
        {
          badge: "Global Reporting",
          tone: "safe",
          heading: "US FTC / FBI IC3 & UK Action Fraud",
          detail: "In the US, report scams to ReportFraud.ftc.gov and ic3.gov (and forward smishing texts to 7726). In the UK, report to Action Fraud and forward scam texts to 7726."
        }
      ],
      redFlags: [
        "Beware of 'recovery agents' on Telegram or Instagram claiming they can hack back stolen funds for an upfront fee — that is a secondary recovery scam."
      ],
      goldenRule: "Speed matters: call your bank's official card-back number and 1930 (or local cybercrime hotline) immediately before scammers move funds."
    }
  ];

  function createEl(tag, className, text) {
    const el = document.createElement(tag);
    if (className) el.className = className;
    if (text !== undefined && text !== null) {
      el.textContent = String(text);
    }
    return el;
  }

  function renderFieldGuide(options) {
    const tabsContainer = options.tabsContainer;
    const bodyContainer = options.bodyContainer;
    const searchInput = options.searchInput;
    if (!tabsContainer || !bodyContainer) return;

    let activeChapterId = options.initialChapterId || FIELD_GUIDE_CHAPTERS[0].id;

    function renderBody() {
      const query = searchInput ? searchInput.value.trim().toLowerCase() : "";
      bodyContainer.replaceChildren();

      const chaptersToShow = query
        ? FIELD_GUIDE_CHAPTERS.filter(function (ch) {
            const hay = [
              ch.title,
              ch.subtitle,
              ch.goldenRule,
              ch.redFlags.join(" "),
              ch.highlights
                .map(function (h) {
                  return h.badge + " " + h.heading + " " + h.detail;
                })
                .join(" ")
            ]
              .join(" ")
              .toLowerCase();
            return hay.includes(query);
          })
        : FIELD_GUIDE_CHAPTERS.filter(function (ch) {
            return ch.id === activeChapterId;
          });

      tabsContainer.classList.toggle("hidden", Boolean(query));

      if (chaptersToShow.length === 0) {
        bodyContainer.appendChild(
          createEl("p", "empty-muted", 'No safety guide topics matched "' + (searchInput ? searchInput.value.trim() : "") + '". Try searching "UPI", "DLT", "APK", "SPF", or "1930".')
        );
        return;
      }

      chaptersToShow.forEach(function (chapter) {
        const section = createEl("article", "guide-chapter");

        const header = createEl("div", "guide-chapter-header");
        header.appendChild(createEl("h4", "guide-chapter-title", chapter.title));
        header.appendChild(createEl("p", "guide-chapter-subtitle", chapter.subtitle));
        section.appendChild(header);

        const cardsGrid = createEl("div", "guide-cards-grid");
        chapter.highlights.forEach(function (item) {
          const card = createEl("div", "guide-card");
          const tone = item.tone || "caution";
          card.appendChild(createEl("span", "risk-pill risk-pill--" + tone, item.badge));
          card.appendChild(createEl("h5", "guide-card-heading", item.heading));
          card.appendChild(createEl("p", "guide-card-detail", item.detail));
          cardsGrid.appendChild(card);
        });
        section.appendChild(cardsGrid);

        if (chapter.redFlags && chapter.redFlags.length > 0) {
          const flagsBox = createEl("div", "guide-flags-box");
          flagsBox.appendChild(createEl("h5", "guide-flags-title", "Watch Out For"));
          const ul = createEl("ul", "guide-flags-list");
          chapter.redFlags.forEach(function (flag) {
            ul.appendChild(createEl("li", "", flag));
          });
          flagsBox.appendChild(ul);
          section.appendChild(flagsBox);
        }

        const ruleBox = createEl("div", "guide-golden-rule");
        const strong = createEl("strong", "", "Golden Rule: ");
        ruleBox.appendChild(strong);
        ruleBox.appendChild(document.createTextNode(chapter.goldenRule));
        section.appendChild(ruleBox);

        bodyContainer.appendChild(section);
      });
    }

    function renderTabs() {
      tabsContainer.replaceChildren();
      FIELD_GUIDE_CHAPTERS.forEach(function (chapter) {
        const btn = createEl("button", "guide-tab-btn");
        btn.type = "button";
        btn.setAttribute("role", "tab");
        const isActive = chapter.id === activeChapterId;
        btn.classList.toggle("is-active", isActive);
        btn.setAttribute("aria-selected", isActive ? "true" : "false");
        btn.textContent = chapter.tabLabel;
        btn.addEventListener("click", function () {
          activeChapterId = chapter.id;
          renderTabs();
          renderBody();
        });
        tabsContainer.appendChild(btn);
      });
    }

    if (searchInput && !searchInput.dataset.guideBound) {
      searchInput.dataset.guideBound = "true";
      searchInput.addEventListener("input", renderBody);
    }

    renderTabs();
    renderBody();
  }

  global.ScamShieldKnowledge = {
    FIELD_GUIDE_CHAPTERS: FIELD_GUIDE_CHAPTERS,
    renderFieldGuide: renderFieldGuide
  };
})(window);
