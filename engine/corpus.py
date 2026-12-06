"""Labeled training corpus and interactive sample presets for ScamShield AI."""

from __future__ import annotations

CATEGORIES: tuple[str, ...] = (
    "phishing_message",
    "fraudulent_website",
    "fake_offer",
    "suspicious_email",
    "social_engineering",
    "legitimate",
)

CATEGORY_LABELS: dict[str, str] = {
    "phishing_message": "Phishing Message",
    "fraudulent_website": "Fraudulent Website / URL",
    "fake_offer": "Fake Offer / Giveaway Scam",
    "suspicious_email": "Suspicious / Spoofed Email",
    "social_engineering": "Social-Engineering Attempt",
    "legitimate": "Legitimate / Benign Content",
}

TRAINING_CORPUS: list[dict[str, str]] = [
    # ------------------------------------------------------------------
    # 1. phishing_message (30 examples)
    # ------------------------------------------------------------------
    {
        "text": "URGENT Chase Alert: Your checking account has been temporarily locked due to suspicious activity. Verify your identity within 2 hours at http://chase-verify-alert.top/restore or access will be permanently suspended.",
        "category": "phishing_message",
    },
    {
        "text": "USPS Delivery Notice: Your parcel US9514901185 could not be delivered due to an incomplete address. Confirm delivery and pay the $2.95 redelivery fee at https://usps-redelivery-fee.icu/pay",
        "category": "phishing_message",
    },
    {
        "text": "SunPass Toll Alert: You have an unpaid toll balance of $6.85. Pay immediately at https://sunpass-toll-invoice.xyz/settle to avoid late penalties and driver license suspension.",
        "category": "phishing_message",
    },
    {
        "text": "Netflix Billing: Your last payment failed and your membership is on hold. Update your credit card details now at http://netflix-billing-update.click/account",
        "category": "phishing_message",
    },
    {
        "text": "Bank of America: Unusual login detected from Moscow. If this was not you, confirm your card PIN and sign in immediately at https://bofa-security-check.xyz/login",
        "category": "phishing_message",
    },
    {
        "text": "FedEx Express: Customs clearance fee of $3.40 required for shipment #882194. Complete payment within 12 hours at https://fedex-customs-clearance.top/pay or item returns to sender.",
        "category": "phishing_message",
    },
    {
        "text": "Apple ID Warning: Your iCloud storage and Apple Pay were locked after unauthorized access. Re-activate your Apple ID now at https://appleid-support-verify.buzz/unlock",
        "category": "phishing_message",
    },
    {
        "text": "PayPal Security: We detected a $740.00 transaction to CryptoSwap. Cancel this payment immediately by verifying your credentials at http://paypa1-resolution-desk.xyz/cancel",
        "category": "phishing_message",
    },
    {
        "text": "Wells Fargo SMS: Your debit card has been frozen for security protection. Reactivate it right away by confirming your SSN and card number at https://wellsfargo-card-restore.top",
        "category": "phishing_message",
    },
    {
        "text": "Amazon Prime Notice: Your Prime membership will auto-renew for $179.99 today. To cancel and claim a refund, verify your billing profile at http://amaz0n-refund-portal.click",
        "category": "phishing_message",
    },
    {
        "text": "IRS Tax Refund Notice: Your 2026 tax rebate of $1,420 is ready for direct deposit. Submit your bank routing number and date of birth at https://irs-rebate-claim.xyz",
        "category": "phishing_message",
    },
    {
        "text": "Coinbase Alert: A withdrawal of 0.45 BTC has been scheduled from your wallet. If you did not authorize this transfer, lock your account now at https://coinbase-auth-guard.icu/freeze",
        "category": "phishing_message",
    },
    {
        "text": "DMV Final Notice: Your vehicle registration and license will be suspended tomorrow due to an unpaid traffic citation. Pay $18.50 immediately at https://dmv-citation-pay.top",
        "category": "phishing_message",
    },
    {
        "text": "AT&T Account Notice: Your wireless line is scheduled for disconnection within 4 hours due to billing verification failure. Sign in at http://att-billing-verify.buzz/restore",
        "category": "phishing_message",
    },
    {
        "text": "Microsoft 365 SMS: Your work mailbox password expires in 30 minutes. Keep your current password by authenticating at https://ms365-sso-keep.xyz/auth",
        "category": "phishing_message",
    },
    {
        "text": "Venmo Alert: Someone requested $480.00 from your Venmo balance. Decline the charge now by logging into https://venmo-dispute-center.click/verify",
        "category": "phishing_message",
    },
    {
        "text": "DHL Parcel Hold: Missing apartment number delayed your international parcel. Update shipping details and pay $1.99 handling at https://dhl-parcel-track.top/reschedule",
        "category": "phishing_message",
    },
    {
        "text": "CitiBank Fraud SMS: Your online banking profile has been restricted. Tap https://citibank-unlock-verify.icu to re-confirm your username, password, and ATM PIN.",
        "category": "phishing_message",
    },
    {
        "text": "Medicare Benefit Update: Your new plastic Medicare card requires address confirmation before Friday or coverage pauses. Confirm at http://medicare-card-update.xyz",
        "category": "phishing_message",
    },
    {
        "text": "HR Payroll Text: Your direct deposit paycheck is on hold due to an expired W-4 verification. Re-enter your bank login at https://workday-payroll-sync.top/login",
        "category": "phishing_message",
    },
    {
        "text": "Zelle Payment Hold: You received $650.00 via Zelle but your account limit must be upgraded. Accept funds by signing into your bank at https://zelle-upgrade-claim.buzz",
        "category": "phishing_message",
    },
    {
        "text": "Spotify Billing Alert: Your subscription was suspended because your card declined. Update payment info within 24 hours at http://spotify-renew-billing.click",
        "category": "phishing_message",
    },
    {
        "text": "Binance Security: API withdrawal enabled from unrecognized device in Singapore. Revoke access immediately via https://binance-api-protect.xyz/revoke",
        "category": "phishing_message",
    },
    {
        "text": "E-ZPass Violation Notice: Unpaid highway toll invoice #EZ-90412 must be cleared today at https://ezpass-invoice-settle.top to prevent a $125 administrative penalty.",
        "category": "phishing_message",
    },
    {
        "text": "Instagram Copyright Warning: Your account will be permanently deleted in 24 hours for trademark infringement. Submit an appeal form at https://ig-appeal-center.icu/form",
        "category": "phishing_message",
    },
    {
        "text": "Capital One Alert: Your credit card was flagged for a $912 charge at BestBuy. Reply or verify ownership immediately at http://capitalone-fraud-verify.xyz",
        "category": "phishing_message",
    },
    {
        "text": "T-Mobile Notice: Your SIM swap request has been initiated. If this wasn't you, cancel the SIM port immediately at https://tmobile-sim-protect.top/cancel",
        "category": "phishing_message",
    },
    {
        "text": "Facebook Meta Security: Unusual login from another country detected. Secure your page now at https://meta-security-checkpoint.buzz/confirm before your ad account is disabled.",
        "category": "phishing_message",
    },
    {
        "text": "UPS Notice: Attempted delivery failed at 10:14 AM. Confirm your home address and $2.50 redelivery fee at https://ups-delivery-confirm.click/track",
        "category": "phishing_message",
    },
    {
        "text": "Social Security SMS: Your SSN benefits have been suspended pending identity verification. Confirm your full details at https://ssa-benefit-verify.xyz/restore",
        "category": "phishing_message",
    },
    {
        "text": "Postal Alert: Incomplete street number on parcel #4491. Confirm your delivery address here: http://track-usps-parcel.top/confirm",
        "category": "phishing_message",
    },
    {
        "text": "SBI Dear Customer: Your YONO SBI account and netbanking will be blocked today because PAN card KYC is expired. Update PAN immediately at https://sbi-pan-kyc-update.top/login",
        "category": "phishing_message",
    },
    {
        "text": "HDFC Bank Alert: Aapka HDFC account aaj raat 10 baje block ho jayega kyunki aapka PAN KYC pending hai. Turant verify kare: http://hdfc-kyc-portal.xyz",
        "category": "phishing_message",
    },
    {
        "text": "Aapka SBI account aaj block ho jayega, turant PAN KYC update kare at https://bit.ly/sbi-kyc-urgent ya SBI_KYC_Update.apk install kare.",
        "category": "phishing_message",
    },
    {
        "text": "ELECTRICITY DISCONNECTION ALERT: Dear Consumer, your power supply will be disconnected tonight at 9:30 PM because previous month electricity bill was not updated. Call officer immediately on +91 98204 55129.",
        "category": "phishing_message",
    },
    {
        "text": "MSEDCL / BESCOM Final Notice: Aaj raat 9:30 baje aapki bijli kat jayegi. Bill update karne ke liye turant hamare electricity officer +91 97112 44810 par call kare.",
        "category": "phishing_message",
    },
    {
        "text": "Parivahan RTO E-Challan Notice: Pending traffic fine INR 2,500 on your vehicle. Download and open RTO_EChallan_Photo.apk to view challan details and pay immediately.",
        "category": "phishing_message",
    },
    {
        "text": "NHAI FASTag Alert: Your FASTag wallet is blacklisted due to pending KYC verification. Update now at https://fastag-kyc-restore.icu to avoid double toll deduction.",
        "category": "phishing_message",
    },
    {
        "text": "PM-Kisan Samman Nidhi Yojana: Your INR 6,000 installment is approved. Install PM_Kisan_Beneficiary_Verify.apk and link Aadhaar bank details today.",
        "category": "phishing_message",
    },
    {
        "text": "India Post Alert: Your speed post parcel IN882194021IN arrived at warehouse but cannot deliver due to missing pincode. Pay INR 25 fee at https://indiapost-parcel-redelivery.buzz",
        "category": "phishing_message",
    },
    {
        "text": "Delhivery Express SMS: Delivery attempted twice for your COD package. Confirm street address within 12 hours at http://delhivery-address-fix.top/track",
        "category": "phishing_message",
    },
    {
        "text": "ICICI Bank SMS from +91 81045 99231: Your debit card is deactivated for security reasons. Reactivate immediately by downloading ICICI_Card_Verify.apk.",
        "category": "phishing_message",
    },
    {
        "text": "Jio Fiber / Airtel Notice: Your SIM KYC documents failed verification and your mobile number will deactivate in 3 hours. Call +91 99103 77182 immediately.",
        "category": "phishing_message",
    },
    {
        "text": "Income Tax Refund SMS: Your ITR refund of INR 18,450 is processed. Submit bank IFSC and debit card PIN at https://incometax-efiling-refund.xyz/claim",
        "category": "phishing_message",
    },
    {
        "text": "BlueDart Courier: Customs duty of INR 199 pending on international shipment. Settle immediately at https://bluedart-customs-pay.click/settle",
        "category": "phishing_message",
    },

    # ------------------------------------------------------------------
    # 2. fraudulent_website (41 examples)
    # ------------------------------------------------------------------
    {
        "text": "https://paypal.com.account-resolution-verify.xyz/signin?token=secure",
        "category": "fraudulent_website",
    },
    {
        "text": "http://198.51.100.42/auth/chase-online-banking/login.php?session=expired",
        "category": "fraudulent_website",
    },
    {
        "text": "https://rnicrosoft-365-sso.icu/oauth/authorize?prompt=login&redirect=steal",
        "category": "fraudulent_website",
    },
    {
        "text": "https://amaz0n-prime-clearance-outlet.top/iphone-16-pro-90-off-flash-sale",
        "category": "fraudulent_website",
    },
    {
        "text": "http://paypa1-support-desk.click/webscr?cmd=_login-submit&dispatch=verify",
        "category": "fraudulent_website",
    },
    {
        "text": "https://metamask-wallet-restore-seed.xyz/connect?import=recovery_phrase",
        "category": "fraudulent_website",
    },
    {
        "text": "https://app1e-icloud-findmy-location.buzz/signin?unlock=device_passcode",
        "category": "fraudulent_website",
    },
    {
        "text": "https://xn--pypal-4ve.com/login/verify-identity-card",
        "category": "fraudulent_website",
    },
    {
        "text": "Click <a href=\"https://evil-credential-harvester.top/login\">https://www.chase.com/verify</a> to unlock your online banking portal immediately.",
        "category": "fraudulent_website",
    },
    {
        "text": "https://login.microsoftonline.com.tenant-auth-check.xyz/common/oauth2/login",
        "category": "fraudulent_website",
    },
    {
        "text": "Flash Outlet Sale! Authentic Dyson Airwrap and Ray-Ban sunglasses 90% OFF today only at https://luxury-outlet-clearance.shop/checkout — Zelle and crypto payment only, no returns.",
        "category": "fraudulent_website",
    },
    {
        "text": "https://ledger-live-firmware-sync.icu/recover — Enter your 24-word recovery seed phrase to synchronize your hardware wallet after mandatory security update.",
        "category": "fraudulent_website",
    },
    {
        "text": "http://192.0.2.88:8080/webmail/owa/auth/logon.aspx?reason=password_expired",
        "category": "fraudulent_website",
    },
    {
        "text": "https://wellsfargo.com@secure-banking-portal.top/signin?verify_pin=true",
        "category": "fraudulent_website",
    },
    {
        "text": "https://coinbase-pro-wallet-connect.click/validate?seed_phrase=required",
        "category": "fraudulent_website",
    },
    {
        "text": "https://docusign-document-viewer.zip/view?doc=wire_invoice&auth=microsoft",
        "category": "fraudulent_website",
    },
    {
        "text": "Shop designer sneakers 85% off liquidation sale at http://nike-factory-liquidation.tk/cart — limited countdown timer, debit card or USDT accepted only!",
        "category": "fraudulent_website",
    },
    {
        "text": "https://g00gle-workspace-admin-verify.xyz/accounts/signin/password",
        "category": "fraudulent_website",
    },
    {
        "text": "https://netflix.com.billing-card-update.mov/YourAccountPayment",
        "category": "fraudulent_website",
    },
    {
        "text": "https://uniswap-airdrop-claim-node.icu/connect-wallet?approve=unlimited",
        "category": "fraudulent_website",
    },
    {
        "text": "http://bit.ly/3xFakeBankLogin — Redirects to unencrypted credential capture page asking for SSN, card CVV, and online banking password.",
        "category": "fraudulent_website",
    },
    {
        "text": "https://bankofamerica-secure-portal.work/login.html?update=billing_cvv",
        "category": "fraudulent_website",
    },
    {
        "text": "https://stripe-merchant-payout-fix.loan/dashboard/verify-bank-routing",
        "category": "fraudulent_website",
    },
    {
        "text": "https://phantom-solana-sync.rest/import-private-key?claim=airdrop",
        "category": "fraudulent_website",
    },
    {
        "text": "https://usps.com.track-redelivery-fee.top/confirm-card-details",
        "category": "fraudulent_website",
    },
    {
        "text": "https://dropbox-shared-file-preview.xyz/oauth/google-login-required",
        "category": "fraudulent_website",
    },
    {
        "text": "http://203.0.113.55/irs-tax-refund/submit-ssn-and-bank-login.php",
        "category": "fraudulent_website",
    },
    {
        "text": "https://steam-community-free-skins-trade.click/login?openid=steal",
        "category": "fraudulent_website",
    },
    {
        "text": "https://chase-online-banking-auth.buzz/verify?card_pin=1&dob=1",
        "category": "fraudulent_website",
    },
    {
        "text": "Fake e-commerce storefront https://electro-deals-warehouse.xyz selling brand-new MacBook Pro M4 for $249 with wire transfer checkout and zero phone support.",
        "category": "fraudulent_website",
    },
    {
        "text": "https://login-chase-verify-portal.top/auth/session?step=pin_confirm",
        "category": "fraudulent_website",
    },
    {
        "text": "https://onlinesbi-pan-kyc-update.top/retail/login.htm?verify=cif",
        "category": "fraudulent_website",
    },
    {
        "text": "https://hdfcbank.com.netbanking-kyc-verify.xyz/login?pan_update=true",
        "category": "fraudulent_website",
    },
    {
        "text": "https://parivahan-echallan-download.icu/files/RTO_Challan_2026.apk",
        "category": "fraudulent_website",
    },
    {
        "text": "https://indiapost-gov-in.track-redelivery.buzz/pay-customs?pincode=missing",
        "category": "fraudulent_website",
    },
    {
        "text": "https://uidai-aadhaar-biometric-update.click/portal/otp-verify",
        "category": "fraudulent_website",
    },
    {
        "text": "https://paytm-wallet-kyc-unblock.work/upi/verify-pin",
        "category": "fraudulent_website",
    },
    {
        "text": "https://icicibank-imobile-activate.xyz/download/iMobile_Secure_Update.apk",
        "category": "fraudulent_website",
    },
    {
        "text": "https://irctc-tatkal-confirm-refund.top/tickets/cancel-upi-claim",
        "category": "fraudulent_website",
    },
    {
        "text": "https://incometax-india-efiling-refund.icu/itr/submit-card-details",
        "category": "fraudulent_website",
    },
    {
        "text": "http://198.51.100.74/delhivery/cod-refund/enter-upi-pin.php",
        "category": "fraudulent_website",
    },

    # ------------------------------------------------------------------
    # 3. fake_offer (41 examples)
    # ------------------------------------------------------------------
    {
        "text": "CONGRATULATIONS! Your email was randomly selected as the grand winner of $750,000 in the International Mega Sweepstakes! Pay a $150 processing insurance fee via gift card to claim today.",
        "category": "fake_offer",
    },
    {
        "text": "Elon Musk & Tesla Official Crypto Giveaway: Send 0.1 BTC or 1 ETH to our verified liquidity address and immediately receive 2x back! Limited 30-minute window at https://tesla-2x-airdrop.xyz",
        "category": "fake_offer",
    },
    {
        "text": "WhatsApp Remote Part-Time Job: Earn $300 to $800 daily from home just liking TikTok and YouTube videos! No experience required. Deposit $50 USDT to unlock VIP merchant tasks.",
        "category": "fake_offer",
    },
    {
        "text": "You have been awarded an unclaimed Federal Small Business Grant of $25,000! No repayment required. Send $200 activation fee via Zelle to release your grant check.",
        "category": "fake_offer",
    },
    {
        "text": "CLAIM YOUR FREE iPHONE 16 PRO MAX! You are our 1,000,000th visitor today. Complete this 30-second survey and enter your credit card for $1.95 shipping.",
        "category": "fake_offer",
    },
    {
        "text": "Telegram Crypto Signal VIP: Our AI trading bot guarantees 25% weekly passive returns risk-free! Minimum deposit $500 in USDT TRC-20 to double your money in 7 days.",
        "category": "fake_offer",
    },
    {
        "text": "Costco Loyalty Reward: Congratulations! You qualified for a $1,000 Costco Shop Card giveaway. Claim within 15 minutes before your prize expires.",
        "category": "fake_offer",
    },
    {
        "text": "Hotel Optimization Task Scam: Join our Telegram work group and earn $450/day clicking 30 hotel bookings! Recharge your workbench wallet with $100 USDC to withdraw commission.",
        "category": "fake_offer",
    },
    {
        "text": "URGENT Inheritance Notification: I am Barrister Samuel representing a late client with your surname leaving $4.8 Million USD. Reply with your passport and bank account to split 50/50.",
        "category": "fake_offer",
    },
    {
        "text": "FREE $750 Shein Gift Card! Test trendy outfits and keep everything free. Just enter your phone number and pay $4.99 verification fee at https://shein-ambassador-free.buzz",
        "category": "fake_offer",
    },
    {
        "text": "Solana Genesis Airdrop Live! Connect your Phantom wallet now to claim 12,500 free SOL tokens before snapshot closes in 1 hour at https://sol-claim-airdrop.top",
        "category": "fake_offer",
    },
    {
        "text": "Work From Home Mystery Shopper: Receive a $2,800 cashier check to evaluate Target and buy $2,000 in Apple gift cards, keep $800 as your weekly pay!",
        "category": "fake_offer",
    },
    {
        "text": "Walmart 70th Anniversary Giveaway: Every shopper gets a guaranteed $500 voucher! Spin the prize wheel now and pay $2 courier handling.",
        "category": "fake_offer",
    },
    {
        "text": "Guaranteed 10x Forex Quantum Bot: Turn $250 into $4,500 in 48 hours! Zero risk, 100% automated profits backed by London brokers. Fund via Bitcoin only.",
        "category": "fake_offer",
    },
    {
        "text": "Congratulations! Your phone number won a brand-new 2026 Mercedes-Benz and $100,000 cash from Pepsi Promo! Contact our claim agent on WhatsApp with $350 customs clearance fee.",
        "category": "fake_offer",
    },
    {
        "text": "Ethereum Foundation 50,000 ETH Community Bonus: Vitalik is matching all ETH deposits 3-for-1 for the next 20 minutes! Participate at https://eth-double-event.icu",
        "category": "fake_offer",
    },
    {
        "text": "Amazon Product Reviewer Program: Get paid $120/hour reviewing electronics from home! Pay a $39 starter kit registration deposit via CashApp to receive your first shipment.",
        "category": "fake_offer",
    },
    {
        "text": "Unclaimed Stimulus Relief Check of $3,200 waiting in your name! Click to claim government relief funds instantly without eligibility checks.",
        "category": "fake_offer",
    },
    {
        "text": "Sugar Daddy Allowance Offer: Looking for a loyal companion to spoil with $2,500 weekly via mobile check deposit. Just send $50 gift card first to prove trust.",
        "category": "fake_offer",
    },
    {
        "text": "Binance Launchpool Exclusive Bonus: Deposit 500 USDT into our community staking pool and earn guaranteed 18% daily APY rewards with instant withdrawal.",
        "category": "fake_offer",
    },
    {
        "text": "Delta Airlines Free Round-Trip Tickets: Celebrate our anniversary by claiming two free first-class tickets! Answer 3 questions and pay $9.95 booking tax.",
        "category": "fake_offer",
    },
    {
        "text": "You Won $50,000 in the WhatsApp Global Lottery Draw! Reference #WIN-8891. Send your full name, address, and $199 courier delivery fee to claim.",
        "category": "fake_offer",
    },
    {
        "text": "Secret TikTok Shop Affiliate Program: Earn $500 daily posting automated AI clips! Purchase our $99 VIP license via crypto to unlock guaranteed payouts.",
        "category": "fake_offer",
    },
    {
        "text": "Home Depot $500 Gift Card Winner! You were chosen from today's shoppers. Claim your reward before midnight by submitting your debit card details.",
        "category": "fake_offer",
    },
    {
        "text": "Free Bitcoin Cloud Mining Trial: Claim 0.25 BTC mined in your reserve wallet! Pay a small 0.005 BTC network gas fee to withdraw your full balance immediately.",
        "category": "fake_offer",
    },
    {
        "text": "Scholarship & Debt Forgiveness Grant: Congratulations! $12,000 student relief awarded unconditionally. Wire $175 notarization fee to release funds today.",
        "category": "fake_offer",
    },
    {
        "text": "VIP Task Platform: Earn $65 per app download and 5-star review! Recharge 80 USDT negative order combo to unlock your frozen $1,420 commission balance.",
        "category": "fake_offer",
    },
    {
        "text": "Starbucks Free Coffee for a Year Giveaway! Enter your card CVV for $1 verification and unlock unlimited Starbucks rewards today.",
        "category": "fake_offer",
    },
    {
        "text": "Arbitrage Crypto Pool: Risk-free 30% profit per trade using our exclusive DEX flash-loan script! Deposit ETH to our smart contract to start earning immediately.",
        "category": "fake_offer",
    },
    {
        "text": "Publishers Clearing Sweepstakes Final Alert: Our prize van is scheduled for your address tomorrow! Pay $250 IRS tax stamp upfront via MoneyGram to release $1.2M check.",
        "category": "fake_offer",
    },
    {
        "text": "Exclusive Telegram side-hustle group: earn $250/day completing simple app store reviews! Small $30 USDT deposit activates instant cashouts.",
        "category": "fake_offer",
    },
    {
        "text": "Ghar baithe roz ₹4,000 kamaye! Sirf YouTube video like aur Google Maps hotel review kare. Daily payment UPI me milega—VIP task unlock karne ke liye ₹1,000 prepaid recharge kare.",
        "category": "fake_offer",
    },
    {
        "text": "WhatsApp Part-Time Work Offer: Earn ₹3,500 to ₹7,000 daily rating Google Maps hotels and liking Instagram reels! Join our Telegram receptionist desk and deposit ₹1,500 task margin to withdraw ₹4,800.",
        "category": "fake_offer",
    },
    {
        "text": "VIP SEBI Institutional Stock & IPO Block Trading Group: Guaranteed 300% profit in upcoming SME IPO allotment! Join WhatsApp VIP desk and transfer margin into our private institutional trading app.",
        "category": "fake_offer",
    },
    {
        "text": "KBC Kaun Banega Crorepati Official WhatsApp Lottery Winner ₹25,00,000! Congratulations! Contact Lottery Manager Rana Pratap on +92 300 8819201 and pay ₹12,500 GST processing fee.",
        "category": "fake_offer",
    },
    {
        "text": "Flipkart Big Billion Days Lucky Draw! Your mobile number won a brand-new MacBook Air and ₹50,000 PhonePe cashback. Pay ₹499 delivery charge via UPI to claim.",
        "category": "fake_offer",
    },
    {
        "text": "Jio 8th Anniversary Free 1-Year 5G Recharge & iPhone 15 Giveaway! Forward this WhatsApp message to 10 groups and claim your prize at https://jio-free-anniversary.buzz",
        "category": "fake_offer",
    },
    {
        "text": "Telegram Crypto & Options VIP Signal Channel: 98% accuracy institutional BankNifty calls—turn ₹10,000 into ₹1,20,000 in 5 trading sessions guaranteed!",
        "category": "fake_offer",
    },
    {
        "text": "Online Work From Home Data Entry Offer: Earn ₹35,000 per week typing PDF pages! Pay ₹850 registration and ID verification deposit via Paytm to start.",
        "category": "fake_offer",
    },
    {
        "text": "Aapka WhatsApp number lucky draw me select hua hai! ₹15 Lakh cash prize jeetne ke liye abhi ₹2,500 registration fee UPI se bheje.",
        "category": "fake_offer",
    },
    {
        "text": "Prepaid Merchant Order Task Group: Complete 20 daily e-commerce product boosts on Telegram and earn 20% commission! Recharge ₹5,000 to release your frozen ₹18,500 balance.",
        "category": "fake_offer",
    },
    {
        "text": "WhatsApp Message from +92 308 4412091: Hello dear, I am HR Recruiter at Amazon India offering remote part-time product review job earning ₹5,000 daily. Message our Telegram mentor to begin.",
        "category": "fake_offer",
    },
    {
        "text": "WhatsApp Message from +62 813 7729 4410: Hi! We are HR recruiters hiring freelance hotel reviewers working from home for ₹4,200/day. Reply YES to claim your first ₹1,200 task bonus.",
        "category": "fake_offer",
    },
    {
        "text": "WhatsApp Recruiter +92 317 9042188: Urgent remote part-time opening! Earn ₹3,000 to ₹6,500 daily completing Flipkart merchant reviews from home. Contact our Telegram HR receptionist.",
        "category": "fake_offer",
    },

    # ------------------------------------------------------------------
    # 4. suspicious_email (39 examples)
    # ------------------------------------------------------------------
    {
        "text": "From: \"David Chen (CEO)\" <david.chen.exec99@gmail.com>\nReply-To: urgent-desk@proton.me\nSubject: Quick favor - Confidential\nAuthentication-Results: mx.corp.com; spf=fail; dkim=fail; dmarc=fail\n\nAre you at your desk? I'm stuck in an investor meeting and need you to urgently purchase 8 Apple Gift Cards ($100 each) for a client appreciation event and email me the scratched PIN codes right away. Keep this confidential.",
        "category": "suspicious_email",
    },
    {
        "text": "From: \"Accounts Receivable\" <billing@vendor-suppl1er.xyz>\nReply-To: payments@settlement-desk.top\nSubject: UPDATED BANKING DETAILS FOR INVOICE #INV-4910\nAuthentication-Results: spf=softfail; dmarc=fail\n\nPlease be advised our corporate bank account changed due to a treasury audit. Update our ACH routing and account numbers immediately for all pending wire transfers.",
        "category": "suspicious_email",
    },
    {
        "text": "From: \"HR Benefits Team\" <hr-portal@acme-benefits-sync.top>\nSubject: Mandatory 2026 Salary & Bonus Revision\nAuthentication-Results: spf=fail; dkim=none; dmarc=fail\n\nPlease review the attached Compensation_Adjustment_2026.pdf.exe before 5:00 PM today or your payroll adjustment will be deferred.",
        "category": "suspicious_email",
    },
    {
        "text": "From: \"DocuSign Electronic Signature\" <notify@docus1gn-viewer.icu>\nReply-To: mailer@doc-relay.xyz\nSubject: Completed: Acquisition Contract Ready for Review\nAuthentication-Results: spf=fail; dmarc=fail\n\nClick Review Document to sign into your Microsoft 365 email account and download Contract_Scan.iso.",
        "category": "suspicious_email",
    },
    {
        "text": "From: \"Sarah Jenkins CFO\" <sjenkins.corporate@outlook.com>\nReply-To: wire-approval@yandex.com\nSubject: Urgent Wire Transfer $64,000 Today\n\nI need you to process a same-day international wire transfer of $64,000 to our new legal counsel. I cannot take calls right now—reply by email for routing instructions.",
        "category": "suspicious_email",
    },
    {
        "text": "From: \"IT Helpdesk Admin\" <admin@corp-mail-quarantine.xyz>\nSubject: 7 Blocked Incoming Emails in Quarantine\nAuthentication-Results: spf=fail; dkim=fail; dmarc=fail\n\nYour inbox has 7 held messages including payroll notices. Release messages now by verifying your corporate password on our webmail portal.",
        "category": "suspicious_email",
    },
    {
        "text": "From: \"PayPal Billing Department\" <service@paypa1-invoices.top>\nReply-To: claims@refund-support.buzz\nSubject: Invoice Paid: $899.00 BTC Purchase Confirmed\n\nYour PayPal account was charged $899.00 for Bitcoin Exchange. If you didn't make this purchase, open the attached Receipt_8812.vbs or call our dispute desk.",
        "category": "suspicious_email",
    },
    {
        "text": "From: \"Vendor Remittance\" <ap@global-logistics-uk.click>\nReturn-Path: <bounce@spoof-relay.xyz>\nSubject: Overdue Invoice #99214 - Final Demand\nAuthentication-Results: spf=fail; dmarc=fail\n\nSee attached Remittance_Overdue.hta for urgent wire payment instructions before legal escalation.",
        "category": "suspicious_email",
    },
    {
        "text": "From: \"President Mark Ellis\" <mark.ellis.office@mail.ru>\nReply-To: mellis.private@gmail.com\nSubject: Urgent Request - Are you available?\n\nHi, I need a discreet favor handled quietly before noon. Do not mention this to accounting yet. Send me your mobile number so I can text gift card instructions.",
        "category": "suspicious_email",
    },
    {
        "text": "From: \"Microsoft Security Team\" <no-reply@rnicrosoft-alerts.icu>\nSubject: Unusual Sign-in Activity Detected\nAuthentication-Results: spf=fail; dkim=fail; dmarc=fail\n\nSomeone accessed your Office 365 account from a new device. Click Check Activity immediately to prevent mailbox lock.",
        "category": "suspicious_email",
    },
    {
        "text": "From: \"Payroll Direct Deposit\" <payroll-update@hr-workday-login.xyz>\nReply-To: hr-verify@fastmail-relay.top\nSubject: Action Required: Re-verify Direct Deposit Account\n\nOur payroll provider flagged a routing mismatch. Open the attached Payroll_Form.lnk or log into our external verification portal.",
        "category": "suspicious_email",
    },
    {
        "text": "From: \"Legal Counsel\" <counsel@patent-enforcement.buzz>\nSubject: Immediate DMCA Copyright Notice & Takedown\nAuthentication-Results: spf=fail; dmarc=fail\n\nYour website contains unauthorized copyrighted images. Download the evidence archive Evidence_Packet.scr immediately to avoid a $50,000 lawsuit.",
        "category": "suspicious_email",
    },
    {
        "text": "From: \"Wire Treasury Desk\" <treasury@bank-wire-clearance.top>\nReply-To: clearance@protonmail.com\nSubject: Re: Vendor Bank Change Authorization\n\nPlease ignore our previous ACH routing numbers and wire today's $92,500 invoice balance to the newly updated offshore beneficiary bank account listed below.",
        "category": "suspicious_email",
    },
    {
        "text": "From: \"SharePoint File Notification\" <share@0nedrive-docs.xyz>\nSubject: \"Q4 Executive Layoff & Bonus List.xlsx\" shared with you\nAuthentication-Results: spf=softfail; dmarc=fail\n\nSign in with your company email and password to view this encrypted spreadsheet.",
        "category": "suspicious_email",
    },
    {
        "text": "From: \"Apple Billing Receipt\" <invoice@app1e-billing-receipts.click>\nReply-To: cancel@support-ticket.icu\nSubject: Your Receipt from Apple - $499.99 Game Purchase\n\nThank you for purchasing 99,000 Gems. If unauthorized, download Cancel_Order.bat or call support within 2 hours.",
        "category": "suspicious_email",
    },
    {
        "text": "From: \"Managing Partner\" <partner.urgent.desk@gmail.com>\nSubject: Wire Transfer Approval Needed Before 2PM\n\nI'm traveling abroad with spotty phone service. Please send $28,000 to our new acquisition escrow vendor right away and reply with the confirmation receipt.",
        "category": "suspicious_email",
    },
    {
        "text": "From: \"Stripe Compliance\" <compliance@str1pe-kyc-check.xyz>\nSubject: Urgent: Payouts Paused Pending Identity Verification\nAuthentication-Results: spf=fail; dkim=fail; dmarc=fail\n\nYour merchant account payouts are frozen. Submit your EIN, SSN, and bank login within 24 hours.",
        "category": "suspicious_email",
    },
    {
        "text": "From: \"Zoom Voicemail Service\" <audio@z00m-voicemail-cloud.top>\nSubject: New Missed Audio Message (2 min 14 sec)\n\nYou have an urgent voicemail from HR Director. Open Attached Voicemail_Recording.js to listen.",
        "category": "suspicious_email",
    },
    {
        "text": "From: \"FedEx Billing\" <billing@fedex-freight-invoice.icu>\nReply-To: collect@freight-pay.xyz\nSubject: Unpaid Customs Invoice #FX-7712\nAuthentication-Results: spf=fail; dmarc=fail\n\nOpen Customs_Clearance_Document.pdf.exe to verify shipment clearance and prevent warehouse auction.",
        "category": "suspicious_email",
    },
    {
        "text": "From: \"Board Chairman\" <chair.office@aol.com>\nReply-To: exec.assistant88@gmail.com\nSubject: Gift Cards for Staff Appreciation\n\nPlease quietly purchase 12 Sephora and Amazon gift cards totaling $1,200 and send me photos of the redemption codes. Do not use the company Slack for this.",
        "category": "suspicious_email",
    },
    {
        "text": "From: \"Bank of America Alerts\" <security@bofa-alert-center.buzz>\nSubject: Secure Message: Suspicious Login Blocked\nAuthentication-Results: spf=fail; dkim=fail; dmarc=fail\n\nDownload and open Secure_Bank_Message.hta using Internet Explorer to unlock your online profile.",
        "category": "suspicious_email",
    },
    {
        "text": "From: \"Supplier Finance\" <ar@apex-materials-llc.top>\nReply-To: finance-change@mail.com\nSubject: URGENT: Updated Beneficiary Account for Pending Payment\n\nWe switched banking partners this morning. Remit all open invoices to our new account effective immediately and confirm via reply email.",
        "category": "suspicious_email",
    },
    {
        "text": "From: \"Google Cloud Billing\" <billing@g00gle-cloud-alerts.xyz>\nSubject: Project Suspension Warning - Delinquent Balance\nAuthentication-Results: spf=fail; dmarc=fail\n\nYour production servers will shut down in 6 hours unless you update billing card info via our external recovery link.",
        "category": "suspicious_email",
    },
    {
        "text": "From: \"Admin Quarantine\" <postmaster@mail-security-scan.click>\nSubject: Undelivered Incoming Wire Confirmation\n\nTwo incoming wire notices were blocked by spam filtering. Enter your email credentials at https://webmail-release-msg.xyz to view them.",
        "category": "suspicious_email",
    },
    {
        "text": "From: \"QuickBooks Online\" <notify@intuit-quickb00ks.icu>\nReply-To: support@qb-helpdesk.top\nSubject: Direct Deposit Settlement Failed\nAuthentication-Results: spf=fail; dkim=fail; dmarc=fail\n\nReview the attached Direct_Deposit_Error.vbs to re-authenticate your business checking credentials.",
        "category": "suspicious_email",
    },
    {
        "text": "From: \"CEO Office\" <ceo.private.line@yahoo.com>\nSubject: Urgent Payment Request - Do Not Delay\n\nNeed you to execute a confidential vendor retainer of $19,750 today. Let me know when the wire clears. Do not discuss with the CFO until tomorrow.",
        "category": "suspicious_email",
    },
    {
        "text": "From: \"DHL Customs\" <customs@dhl-express-clearance.xyz>\nSubject: Package Detained - Tax Invoice Attached\nAuthentication-Results: spf=fail; dmarc=fail\n\nExtract the enclosed Shipping_Label_Details.iso file and run the viewer to authorize delivery.",
        "category": "suspicious_email",
    },
    {
        "text": "From: \"Wells Fargo Treasury\" <alerts@wellsfarg0-online.top>\nReply-To: verify@security-bank-desk.xyz\nSubject: Mandatory Account Re-Validation\n\nFailure to re-verify your corporate ACH signer credentials within 24 hours will result in frozen outbound wires.",
        "category": "suspicious_email",
    },
    {
        "text": "From: \"Adobe Sign\" <adobe@ad0be-echosign.buzz>\nSubject: Action Required: Sign Severance & Tax Agreement\nAuthentication-Results: spf=fail; dkim=fail; dmarc=fail\n\nLog in with your Office 365 credentials at https://ad0be-echosign.buzz/auth to open the PDF.",
        "category": "suspicious_email",
    },
    {
        "text": "From: \"Tax Audit Office\" <audit@irs-compliance-desk.click>\nReply-To: agent.cole@proton.me\nSubject: Notice CP2000 - Immediate Response Required\n\nOpen the attached Tax_Penalty_Notice.pdf.exe and remit settlement immediately to avoid asset seizure.",
        "category": "suspicious_email",
    },
    {
        "text": "From: \"Executive Desk\" <exec.travel.help@gmail.com>\nSubject: Quick favor while traveling\n\nHi, I'm in transit with bad cell signal—can you quickly buy four $100 Apple cards and reply with the PIN numbers? Will reimburse tonight.",
        "category": "suspicious_email",
    },
    {
        "text": "From: \"GST Compliance Portal\" <notice@gst-india-efiling.xyz>\nReply-To: tax-officer@proton.me\nSubject: URGENT: GST Return Mismatch Penalty Notice\nAuthentication-Results: spf=fail; dkim=fail; dmarc=fail\n\nDownload and extract GST_Assessment_Notice_2026.pdf.exe immediately or face bank account attachment.",
        "category": "suspicious_email",
    },
    {
        "text": "From: \"HDFC Corporate NetBanking\" <alerts@hdfc-corp-cert.top>\nReply-To: support@banking-cert-renew.icu\nSubject: Mandatory Digital Token Certificate Expiry\nAuthentication-Results: spf=fail; dmarc=fail\n\nYour corporate RTGS/NEFT token expires in 4 hours. Re-upload your login PIN and key via our recovery form.",
        "category": "suspicious_email",
    },
    {
        "text": "From: \"Managing Director Rajesh\" <rajesh.md.private@gmail.com>\nReply-To: finance-urgent@yandex.com\nSubject: Confidential RTGS Vendor Settlement\n\nI am in a board meeting with auditors. Initiate an urgent RTGS transfer of INR 4,85,000 to our new consultant account today and keep this strictly confidential.",
        "category": "suspicious_email",
    },
    {
        "text": "From: \"EPFO PF Grievance\" <claims@epfo-uan-kyc.buzz>\nSubject: EPF Withdrawal On Hold - Aadhaar Mismatch\nAuthentication-Results: spf=softfail; dmarc=fail\n\nOpen the attached EPFO_Claim_Form.vbs and enter your UAN password to avoid claim rejection.",
        "category": "suspicious_email",
    },
    {
        "text": "From: \"ICICI Bank Security\" <noreply@icic1-alerts-desk.xyz>\nReply-To: helpdesk@icici-verify.click\nSubject: High-Value IMPS Transfer Blocked\nAuthentication-Results: spf=fail; dkim=fail; dmarc=fail\n\nVerify your internet banking user ID and transaction password immediately to lift hold.",
        "category": "suspicious_email",
    },
    {
        "text": "From: \"HR Payroll Operations\" <payroll@corp-salary-revision.top>\nSubject: Revised CTC & Appraisal Letter 2026\n\nPlease review the enclosed Appraisal_Letter_2026.iso and sign into your Microsoft 365 account to unlock PDF.",
        "category": "suspicious_email",
    },
    {
        "text": "From: \"Customs Clearance Desk\" <clearance@mumbai-aircargo-intl.xyz>\nReply-To: agent.sharma99@gmail.com\nSubject: Hold Notice: Parcel Clearance Fee Due\nAuthentication-Results: spf=fail; dmarc=fail\n\nPay INR 32,000 customs penalty today via wire transfer or face legal prosecution.",
        "category": "suspicious_email",
    },
    {
        "text": "From: \"Founder Office\" <founder.urgent@outlook.com>\nSubject: Urgent Amazon Gift Cards Needed\n\nAre you free right now? Buy 10 Amazon India gift vouchers of ₹5,000 each and email me the voucher codes for our VIP client event.",
        "category": "suspicious_email",
    },

    # ------------------------------------------------------------------
    # 5. social_engineering (45 examples)
    # ------------------------------------------------------------------
    {
        "text": "CRITICAL WINDOWS DEFENDER ALERT: Your computer is infected with Trojan spyware stealing your bank logins! Do NOT shut down your PC. Call Microsoft Certified Tech Support at 1-888-555-0192 and install AnyDesk so our engineer can remove the hackers.",
        "category": "social_engineering",
    },
    {
        "text": "This is Officer Reynolds from the Chase Fraud Prevention Desk calling. Someone in Miami just tried to wire $3,500 out of your checking account. Read back the 6-digit OTP verification code we just texted you right now so I can reverse the fraudulent transfer.",
        "category": "social_engineering",
    },
    {
        "text": "FEDERAL WARRANT NOTICE: Your Social Security Number has been suspended due to drug trafficking and money laundering investigations in Texas. Stay on the phone, do not tell anyone, and convert your savings into Bitcoin at a CoinFlip ATM immediately or police will arrest you within 45 minutes.",
        "category": "social_engineering",
    },
    {
        "text": "Hey sweetheart, I don't want anyone else knowing our business yet—my uncle runs a private institutional gold and USDT liquidity node that made me $85,000 last month. Download this private APK app and transfer $2,000 quietly tonight so we can build our future together.",
        "category": "social_engineering",
    },
    {
        "text": "Grandma please help, I was in a car accident and arrested for a fender bender! My lawyer says you must wire $4,500 via Zelle or buy Target gift cards right now for bail. Please don't tell Mom or Dad, they'll be furious!",
        "category": "social_engineering",
    },
    {
        "text": "APPLE SUPPORT SECURITY: Your iCloud has been breached by Russian hackers. Download TeamViewer QuickSupport right now and give me the 9-digit session ID so I can protect your bank accounts before they drain your balance.",
        "category": "social_engineering",
    },
    {
        "text": "Hello, this is IT Support verifying an urgent VPN migration. We need you to approve the Duo / Okta MFA push notification hitting your phone right now and read us the bypass code so your account isn't locked out.",
        "category": "social_engineering",
    },
    {
        "text": "PayPal Security Desk: To cancel the unauthorized $1,200 MacBook order on your account, download UltraViewer on your laptop and log into your online bank so we can issue the instant refund.",
        "category": "social_engineering",
    },
    {
        "text": "IRS Criminal Investigation Final Call: An arrest warrant has been issued for unpaid back taxes. Do not hang up or consult anyone. Purchase $1,500 in Google Play gift cards and read the numbers over the phone to settle your federal citation.",
        "category": "social_engineering",
    },
    {
        "text": "Hi, this is Detective Miller with the County Sheriff's Office. You missed mandatory federal jury duty and face immediate contempt jail time unless you pay a $900 bond voucher via Bitcoin kiosk today. Keep the line open while driving to the store.",
        "category": "social_engineering",
    },
    {
        "text": "AMAZON FRAUD DEPARTMENT: Your Prime account was used to purchase $2,400 in gift cards. Keep your computer turned on, install ScreenConnect, and type your bank login so our refund server can credit your account.",
        "category": "social_engineering",
    },
    {
        "text": "Bank Teller Coaching Warning: When you go inside the branch to withdraw $15,000 in cash to safeguard your money from our internal hacker investigation, do NOT tell the teller it's for fraud protection—tell them it's for home kitchen remodeling.",
        "category": "social_engineering",
    },
    {
        "text": "URGENT RANSOM THREAT: I hacked your webcam and recorded private videos from your browser. Send $1,800 in Bitcoin within 24 hours or I will email everything to all your contacts and employer.",
        "category": "social_engineering",
    },
    {
        "text": "Hey it's your boss on a new temporary number—my phone broke during travel. I'm locked out of corporate email and desperately need you to buy 5 Steam gift cards right now and text me the codes. Keep it between us until I land.",
        "category": "social_engineering",
    },
    {
        "text": "Coinbase Security Specialist calling: Your account is currently under brute-force attack. Move all your ETH immediately into the temporary safe-vault wallet address we text you, and share your 2FA code to whitelist the transfer.",
        "category": "social_engineering",
    },
    {
        "text": "Geek Squad Auto-Renewal Alert: $499.99 was just deducted from your checking account! Call 1-800-555-0188 immediately and install RustDesk remote software to fill out our cancellation refund form.",
        "category": "social_engineering",
    },
    {
        "text": "Please verify your identity for our Zelle refund verification: read back the 6-digit SMS security code from your bank right now. Even though the text says do not share it, that only applies to outside callers—I am your assigned fraud caseworker.",
        "category": "social_engineering",
    },
    {
        "text": "Customs & Border Patrol Alert: A package addressed to you containing illegal contraband was intercepted at the border. Press 1 to speak with Agent Carter and verify your bank balance via gift cards to clear your name.",
        "category": "social_engineering",
    },
    {
        "text": "Romance Partner Emergency: My offshore oil-rig contract account was frozen by customs and I need $3,200 wired urgently to pay port clearance so I can finally fly home to meet you next week. Please don't tell your family about sending it.",
        "category": "social_engineering",
    },
    {
        "text": "Utility Shutoff Vishing: This is ConEd Disconnection Services. A technician is 20 minutes away to cut your electricity unless you pay $480 immediately via Zelle or Apple Cash over the phone.",
        "category": "social_engineering",
    },
    {
        "text": "McAfee Total Protection Pop-up: CRITICAL ERROR 0x8007002! Banking Trojans Active! Call support immediately at +1-844-555-0133 and grant AnyDesk permission to prevent identity theft.",
        "category": "social_engineering",
    },
    {
        "text": "Hi, I accidentally sent a 6-digit verification code to your phone instead of mine while recovering my Google account! Can you please text me that 6-digit code right back? Really appreciate it!",
        "category": "social_engineering",
    },
    {
        "text": "FBI Cyber Crime Unit: Your IP address was flagged for darknet activity. To clear your record before morning raid, transfer your bank funds into a protective crypto wallet via CashApp immediately.",
        "category": "social_engineering",
    },
    {
        "text": "Instagram Recovery Helper: My friend lost access to her account and Instagram told us we need two trusted contacts to forward their account recovery link. Please screenshot the SMS link you just got and send it to me!",
        "category": "social_engineering",
    },
    {
        "text": "Wells Fargo Security Investigator: Our branch manager is suspected of insider theft, so stay quiet when withdrawing $9,500 cash and deposit it into the federal reserve Bitcoin machine we send you on Maps.",
        "category": "social_engineering",
    },
    {
        "text": "Norton Security Refund Scam: Oops, our billing agent accidentally refunded $4,000 instead of $400 into your bank via TeamViewer! You must go buy gift cards and return the $3,600 difference today or our company will prosecute you.",
        "category": "social_engineering",
    },
    {
        "text": "Tech Support Remote Takeover: Do not touch your mouse while our technician runs a system check in LogMeIn Rescue. Keep your banking tab open so we can verify malware wasn't injected.",
        "category": "social_engineering",
    },
    {
        "text": "Crypto Investment Mentor: Don't listen to bank warnings—they just want to keep your money earning 0%. Withdraw your 401k quietly, convert to USDT on our private platform, and lock in 40% monthly profit.",
        "category": "social_engineering",
    },
    {
        "text": "Emergency Boss Text: Are you busy? I need an urgent confidential favor, do not call me because I'm with clients. Send your personal WhatsApp and buy $500 in Visa gift cards immediately.",
        "category": "social_engineering",
    },
    {
        "text": "Kidnapping Virtual Extortion: We have your daughter in our van! Do not hang up or call 911 or she gets hurt. Drive straight to CVS and load $2,000 onto Green Dot MoneyPak cards right now.",
        "category": "social_engineering",
    },
    {
        "text": "Hello, this is bank fraud security—please read back the 6-digit SMS code sent to your phone right now so our agent can block an unauthorized wire.",
        "category": "social_engineering",
    },
    {
        "text": "OLX Buyer Message: I have already paid via PhonePe Business! Scan this QR code and enter your UPI PIN to receive ₹8,500 directly into your bank account.",
        "category": "social_engineering",
    },
    {
        "text": "Apna UPI PIN dale aur ₹5,000 turant apne bank account me prapt kare! Maine GPay collect request bhej diya hai, approve karke PIN enter kare.",
        "category": "social_engineering",
    },
    {
        "text": "CBI & Mumbai Customs Digital Arrest Notice from +92 314 8821904: A FedEx parcel under your Aadhaar card contains MDMA narcotics and 5 fake passports. You are under Digital Arrest—join Skype video call right now, do NOT hang up or tell anyone, and transfer ₹1,50,000 to RBI verification escrow.",
        "category": "social_engineering",
    },
    {
        "text": "TRAI & Delhi Police Narcotics Cyber Cell: Your mobile number will be disconnected in 2 hours for illegal money laundering! Stay on WhatsApp video interrogation under Digital Arrest until you verify your bank balance via RTGS.",
        "category": "social_engineering",
    },
    {
        "text": "WhatsApp Invite: Namaste! You are cordially invited to Sharma family wedding. Download and open Wedding_Invitation_Card.apk to see venue map and guest list.",
        "category": "social_engineering",
    },
    {
        "text": "SBI Rewardz Alert on WhatsApp: Your ₹4,999 festival reward points expire tonight! Install attached SBI_Rewardz_Redeem.apk and grant SMS permission to redeem.",
        "category": "social_engineering",
    },
    {
        "text": "OLX Buyer Collect Request: Scan PhonePe QR aur apna UPI PIN enter kare ₹10,000 advance receive karne ke liye—paise turant bank account me aayenge.",
        "category": "social_engineering",
    },
    {
        "text": "GPay Refund Trap: Maine ₹4,500 ka UPI collect request bheja hai, approve karke apna UPI PIN dale to aapke account me paise credit ho jayenge.",
        "category": "social_engineering",
    },
    {
        "text": "Hey, I accidentally entered your phone number while setting up my WhatsApp! Can you forward the 6-digit WhatsApp verification code you just received by SMS?",
        "category": "social_engineering",
    },
    {
        "text": "Hi Mom, my phone dropped in water and broke so this is my new WhatsApp number. Can you urgently transfer ₹18,500 to my friend's UPI right now? I'm in class and can't take calls.",
        "category": "social_engineering",
    },
    {
        "text": "Army Canteen / Olx Seller: Sir I am posted at border duty, sending Army courier pickup for your sofa. Accept this ₹2 UPI request and enter your UPI PIN twice to receive ₹15,000 advance.",
        "category": "social_engineering",
    },
    {
        "text": "Fake Electricity Officer Call/WhatsApp: Bijli katne se bachane ke liye abhi Play Store se AnyDesk ya QuickSupport app download kare aur apna 9-digit screen code bataye.",
        "category": "social_engineering",
    },
    {
        "text": "Income Tax / ED Digital Arrest Threat: Do not disconnect video call or step outside your room! Keep camera on and move your mutual fund savings into the court supervision account for clearance.",
        "category": "social_engineering",
    },
    {
        "text": "Tech Support Vishing: Your Aadhaar biometric was leaked on the dark web. Install TeamViewer Host and share OTP bataye so our cyber officer can lock your bank accounts.",
        "category": "social_engineering",
    },

    # ------------------------------------------------------------------
    # 6. legitimate (80 examples — rich hard negatives + everyday messages)
    # ------------------------------------------------------------------
    {
        "text": "Chase Security Notice: We noticed a new sign-in to your mobile app. Remember, we will never ask for your PIN, password, or OTP; if you did not recognize this login, call the number on the back of your card.",
        "category": "legitimate",
    },
    {
        "text": "Your Google verification code is 482910. Do not share this verification code with anyone. Google will never ask you for this code over a phone call or text message.",
        "category": "legitimate",
    },
    {
        "text": "UPS My Choice: Your package 1Z999AA10123456784 from Best Buy is scheduled for delivery tomorrow between 2:00 PM and 5:00 PM. Track your shipment anytime at https://www.ups.com/track",
        "category": "legitimate",
    },
    {
        "text": "Bank of America Security Reminder: We never request your password, PIN, or one-time verification code via email, text, or phone call. For account help, always call the number on the back of your card.",
        "category": "legitimate",
    },
    {
        "text": "GitHub: 739104 is your two-factor authentication code. Do not share this code with anyone. If you did not try to sign in, you can safely ignore this message and review your security settings.",
        "category": "legitimate",
    },
    {
        "text": "Hey! Are we still on for coffee at 4:00 PM near the library? Let me know if you're running late so I can grab a table.",
        "category": "legitimate",
    },
    {
        "text": "Hi team, quick reminder that Q3 budget spreadsheets are due Friday at 3pm in the shared Google Drive folder. Let me know if you need edit permissions.",
        "category": "legitimate",
    },
    {
        "text": "Apple ID Verification Code: 592841. Do not share it with anyone. Apple Support will never ask you for this code, your password, or your device passcode.",
        "category": "legitimate",
    },
    {
        "text": "From: \"Chase Security Alerts\" <no-reply@chase.com>\nSubject: Security Reminder: Protecting Your Verification Codes\nAuthentication-Results: mx.chase.com; spf=pass; dkim=pass; dmarc=pass\n\nChase will never ask for your PIN, password, or OTP. Call the number on the back of your card or sign in directly at https://www.chase.com/security.",
        "category": "legitimate",
    },
    {
        "text": "FedEx Delivery Notification: Your order #FDX-88412 has shipped from Seattle, WA. View official tracking updates anytime at https://www.fedex.com/fedextrack",
        "category": "legitimate",
    },
    {
        "text": "Amazon OTP: 318492 is your sign-in verification code. For your security, do not share this verification code with anyone, including people claiming to work for Amazon.",
        "category": "legitimate",
    },
    {
        "text": "Wells Fargo Alert: Your monthly checking statement is now available inside the official Wells Fargo app. We will never ask for your PIN, password, or OTP by text or phone.",
        "category": "legitimate",
    },
    {
        "text": "From: \"Payroll Services\" <payroll@acme-corp.internal>\nSubject: 2026 Direct Deposit Holiday Schedule\nAuthentication-Results: spf=pass; dkim=pass; dmarc=pass\n\nHi everyone, please note that Friday paychecks will post one day early next week due to the bank holiday. No action is needed on your part.",
        "category": "legitimate",
    },
    {
        "text": "Hey Sarah, can you review the vendor invoice PDF inside Jira ticket FIN-204 before tomorrow's 10am sprint sync? Thanks!",
        "category": "legitimate",
    },
    {
        "text": "USPS Informed Delivery: Your package is arriving today by 8:00 PM. No signature is required. Track details at https://tools.usps.com/go/TrackConfirmAction",
        "category": "legitimate",
    },
    {
        "text": "Microsoft account security code: 604218. Do not reply or share this code with anyone. If you didn't request this code, update your password in your Microsoft account settings.",
        "category": "legitimate",
    },
    {
        "text": "IT Service Desk Notice: Scheduled Okta maintenance runs Sunday 02:00-04:00 UTC. Remember, IT will never ask for your password or MFA approval code over chat or phone.",
        "category": "legitimate",
    },
    {
        "text": "Billing receipt: Your Spotify Premium plan renewed today for $11.99 on Visa ending in 4412. Manage your subscription anytime at https://www.spotify.com/account",
        "category": "legitimate",
    },
    {
        "text": "Mom: Picked up groceries and left the spare house keys on the kitchen counter. Text me when you get home safely!",
        "category": "legitimate",
    },
    {
        "text": "PayPal Security Tip: Legitimate PayPal emails always address you by your full name and never ask for your password, bank PIN, or verification code. Visit https://www.paypal.com directly.",
        "category": "legitimate",
    },
    {
        "text": "Hey, just sent you $25 on Venmo for dinner last night. Thanks again for covering the tip!",
        "category": "legitimate",
    },
    {
        "text": "Your appointment with Dr. Patel at Redwood Family Clinic is confirmed for Tuesday at 10:30 AM. Reply C to confirm or call our office directly at 555-0194.",
        "category": "legitimate",
    },
    {
        "text": "Citi Fraud Prevention Reminder: Never share your one-time passcode with anyone, even callers claiming to be bank fraud agents. Hang up and call the number on the back of your card.",
        "category": "legitimate",
    },
    {
        "text": "Amazon.com order confirmation: Your package containing Anker USB-C Cable has shipped! View order details inside Your Orders at https://www.amazon.com",
        "category": "legitimate",
    },
    {
        "text": "Can you pick up milk, eggs, and sourdough bread on your way home? Also check if the UPS box arrived on the front porch.",
        "category": "legitimate",
    },
    {
        "text": "Netflix receipt: Your Standard monthly plan renewed for $15.49. Review your billing history and payment method inside https://www.netflix.com/account",
        "category": "legitimate",
    },
    {
        "text": "Happy birthday!! Hope you have an awesome weekend celebrating with everyone. Let's catch up over lunch next week.",
        "category": "legitimate",
    },
    {
        "text": "Capital One Security Notice: Did you approve a $38.50 charge at Whole Foods? For your protection, we will never ask for your PIN, password, or OTP. Call the number on the back of your card if unsure.",
        "category": "legitimate",
    },
    {
        "text": "Hi Alex, thanks for signing the NDA. I uploaded our countersigned copy to the shared project folder for your records. Have a great weekend!",
        "category": "legitimate",
    },
    {
        "text": "University Registrar Reminder: Fall semester course registration opens Monday at 8:00 AM through the official student portal. Check your hold status ahead of time.",
        "category": "legitimate",
    },
    {
        "text": "Your Citibank monthly eStatement is now available in the mobile app. Log in at https://www.citi.com anytime to review your balance.",
        "category": "legitimate",
    },
    {
        "text": "Discover Card Statement Alert: Your statement closing October 28 is ready to view at https://www.discover.com. Automatic payment is scheduled.",
        "category": "legitimate",
    },
    {
        "text": "DHL Express Notification: Waybill 4920184712 is out with courier for delivery today. Track progress at https://www.dhl.com.",
        "category": "legitimate",
    },
    {
        "text": "FedEx Delivery Manager: Package from Nike.com arrived at your local distribution hub. Check details on https://www.fedex.com.",
        "category": "legitimate",
    },
    {
        "text": "Slack note from Priya: I pushed the API schema updates to main and updated the Confluence docs. Ping me if anything breaks locally.",
        "category": "legitimate",
    },
    {
        "text": "Hi everyone, don't forget our quarterly all-hands town hall starts at 2:00 PM PT in the main auditorium and on Google Meet.",
        "category": "legitimate",
    },
    {
        "text": "Hey Jordan, are we still meeting at Trader Joe's or the coffee shop before the movie tonight? Text me when you head out.",
        "category": "legitimate",
    },
    {
        "text": "United Airlines Check-in Open: Your flight UA418 to Chicago boards tomorrow at 9:15 AM. Get your boarding pass at https://www.united.com.",
        "category": "legitimate",
    },
    {
        "text": "Google Calendar Reminder: Weekly Engineering Sync starts in 10 minutes. Agenda notes are attached to the invite.",
        "category": "legitimate",
    },
    {
        "text": "American Express Security Tip: We will never ask for your PIN, password, or one-time verification code by phone or email. Always call the number on the back of your card.",
        "category": "legitimate",
    },
    {
        "text": "Square Receipt: Thank you for your $14.75 purchase at Tartine Bakery. View your itemized receipt in the Square app.",
        "category": "legitimate",
    },
    {
        "text": "Slack 2FA Code: 620194 is your workspace sign-in code. Never share this verification code with anyone, including coworkers.",
        "category": "legitimate",
    },
    {
        "text": "Hey Marcus, I reviewed your pull request and left two minor nitpicks on the unit tests. Looks great overall!",
        "category": "legitimate",
    },
    {
        "text": "Best Buy Curbside Pickup: Your order is ready at the Market Street store. Check in using the Best Buy mobile app when you arrive.",
        "category": "legitimate",
    },
    {
        "text": "City Public Library Reminder: Two borrowed books are due back this Thursday. Renew online through your library card portal.",
        "category": "legitimate",
    },
    {
        "text": "Good morning! Traffic on Highway 101 is backed up near Exit 14, so I'll join the 9:30 standup remotely from my laptop.",
        "category": "legitimate",
    },
    {
        "text": "GitLab Security Notice: A personal access token was created on your profile. If this was you, no further action is needed.",
        "category": "legitimate",
    },
    {
        "text": "DoorDash Order Delivered: Your order from Sweetgreen was left at the front door. Enjoy your lunch!",
        "category": "legitimate",
    },
    {
        "text": "Hi team, quick heads-up: I moved the design review sync to 2:00 PM in Room 3A and shared the Figma slides in Slack.",
        "category": "legitimate",
    },
    {
        "text": "Reminder from HR: Please enter your vacation days and PTO requests inside Workday before the end of the quarter.",
        "category": "legitimate",
    },
    {
        "text": "Hey, are you free for lunch or coffee on Thursday afternoon? We can grab sandwiches near the office.",
        "category": "legitimate",
    },
    {
        "text": "UPS Tracking Alert: Your shipment from REI has shipped and is scheduled for delivery Friday. Track it at https://www.ups.com/track.",
        "category": "legitimate",
    },
    {
        "text": "Thank you for your payment! Your Comcast Xfinity monthly bill of $65.00 has posted. View your billing statement at https://www.xfinity.com.",
        "category": "legitimate",
    },
    {
        "text": "Hey Sarah, could you send over the architecture notes before tomorrow morning's standup? Appreciate it!",
        "category": "legitimate",
    },
    {
        "text": "Chase AutoPay Notice: Your scheduled credit card payment was processed successfully. No action required; view details at https://www.chase.com.",
        "category": "legitimate",
    },
    {
        "text": "Hey, quick question—are we still doing dinner on Friday night or pushing it to Saturday? Let me know what works for our group.",
        "category": "legitimate",
    },
    {
        "text": "Team reminder: Please submit your quarterly expense reports and sprint notes in Confluence before Friday afternoon.",
        "category": "legitimate",
    },
    {
        "text": "Thanks for grabbing dinner with us last night! I will send over the shared photos tonight once I get home.",
        "category": "legitimate",
    },
    {
        "text": "Reminder: Your monthly water utility autopay of $54.20 is scheduled for Monday. View your bill anytime inside the city portal.",
        "category": "legitimate",
    },
    {
        "text": "Hi Maya, can you share the updated roadmap presentation slides with our engineering team before the afternoon sync?",
        "category": "legitimate",
    },
    {
        "text": "AX-HDFCBK-S: INR 1,450.00 debited from HDFC Bank A/c XX4821 on 06-12-26 at Swiggy. Avl Bal INR 48,210.50. Bank NEVER asks for OTP, PIN, CVV, or UPI PIN. Call 18002026161 if unauthorized.",
        "category": "legitimate",
    },
    {
        "text": "VM-SBIBNK-S: Dear Customer, 649201 is your OTP for SBI netbanking login. SBI never asks you to share OTP, PIN, or install remote support apps. Do not share this code with anyone.",
        "category": "legitimate",
    },
    {
        "text": "JD-ICICIB-S: Your ICICI Bank Credit Card XX9014 statement for Nov 2026 is generated. Remember, we never ask for CVV, OTP, or UPI PIN to receive refunds. View details at https://www.icicibank.com.",
        "category": "legitimate",
    },
    {
        "text": "AX-AXISBK-S: Your UPI transaction of INR 380.00 to Blue Tokai Coffee was successful via Ref 434019284712. Axis Bank never asks for your MPIN or OTP.",
        "category": "legitimate",
    },
    {
        "text": "AD-INDPST-T: Your India Post Speed Post article ED492018472IN has been dispatched from Bengaluru NSH. Track official status at https://www.indiapost.gov.in.",
        "category": "legitimate",
    },
    {
        "text": "IRCTC: PNR 4829104821 Train 12952 Mumbai Rajdhani confirmed B4/32, Dep 16:55 from NDLS. Carry valid photo ID during journey. Happy Journey!",
        "category": "legitimate",
    },
    {
        "text": "IndiGo: Web check-in is now open for flight 6E-214 DEL to BLR departing tomorrow at 07:15 AM. Download boarding pass at https://www.goindigo.in.",
        "category": "legitimate",
    },
    {
        "text": "VM-BESCOM-T: Your monthly electricity bill for Account 88219041 is INR 1,840.00, due on 20-12-26. Pay securely through BESCOM official portal https://www.bescom.karnataka.gov.in.",
        "category": "legitimate",
    },
    {
        "text": "[06/12/26, 10:15 AM] Rohan: Hey, reached office yet?\n[06/12/26, 10:16 AM] Ananya: Just entered gate 2, grabbing chai first. Meeting at 10:30?\n[06/12/26, 10:17 AM] Rohan: Yes, conference room 3.",
        "category": "legitimate",
    },
    {
        "text": "[06/12/26, 7:40 PM] Mom: Did you reach home safely?\n[06/12/26, 7:42 PM] Vikram: Yes Ma, just parked! Bringing fruits and milk tomorrow morning.",
        "category": "legitimate",
    },
    {
        "text": "Hey! Sent you ₹320 on GPay for lunch and filter coffee today. Let me know when you get it!",
        "category": "legitimate",
    },
    {
        "text": "Bro just sent ₹450 to your UPI ID for movie tickets and auto split last night, check Google Pay!",
        "category": "legitimate",
    },
    {
        "text": "Hi everyone on the project group, I uploaded the final hackathon demo deck and screenshots to Drive. Let's rehearse at 5pm!",
        "category": "legitimate",
    },
    {
        "text": "AD-AIRTEL-S: Your Airtel Postpaid bill of INR 599.00 is paid. Thank you! Manage your plan anytime inside the official Airtel Thanks app or https://www.airtel.in.",
        "category": "legitimate",
    },
    {
        "text": "Kotak Mahindra Bank Alert: You never need to enter a UPI PIN to receive money into your account. Stay safe and view alerts inside the Kotak Mobile Banking app.",
        "category": "legitimate",
    },
    {
        "text": "Hey Neha, are we still meeting at Starbucks Indiranagar at 6 PM? Traffic near Silk Board is a bit slow so I might be 10 mins late.",
        "category": "legitimate",
    },
    {
        "text": "Paytm Security Reminder: Never share your OTP, UPI PIN, or ATM PIN with anyone over phone or WhatsApp. You only enter your PIN when sending money, never to receive.",
        "category": "legitimate",
    },
    {
        "text": "Zomato Order Update: Your order from Meghana Foods is packed and our delivery partner Arjun is on the way to your location.",
        "category": "legitimate",
    },
    {
        "text": "JD-UIDAI-G: Reminder from UIDAI: Lock your Aadhaar biometrics anytime via mAadhaar app or https://myaadhaar.uidai.gov.in. Never share OTP with unknown callers.",
        "category": "legitimate",
    },
    {
        "text": "06/12/2026, 14:20 - Karthik: Hey guys, Saturday badminton court booked for 7 AM.\n06/12/2026, 14:22 - Dev: Count me in! Bringing extra shuttlecocks.",
        "category": "legitimate",
    },
    {
        "text": "IRCTC: PNR 8294017263 Train 12302 Howrah Rajdhani confirmed A1/18, Dep 16:50 from NDLS. Wishing you a pleasant journey.",
        "category": "legitimate",
    },
    {
        "text": "Sent ₹190 on Google Pay for dinner and cab split yesterday! Let me know when you see it in GPay.",
        "category": "legitimate",
    },
]

SAMPLE_SCENARIOS: list[dict[str, str]] = [
    {
        "id": "sms_kyc_apk_smish",
        "title": "SBI PAN/KYC Block & APK Smish",
        "badge": "SMS Smishing",
        "content_type": "sms",
        "expected_risk": "critical",
        "sender": "+91 98204 55129",
        "reply_to": "",
        "subject": "",
        "url": "https://bit.ly/sbi-pan-kyc-update",
        "content": (
            "URGENT SBI ALERT: Aapka SBI YONO account aaj raat block ho jayega kyunki PAN KYC pending hai. "
            "Turant update karne ke liye https://bit.ly/sbi-pan-kyc-update par click kare ya attached "
            "SBI_PAN_KYC_Update.apk install kare."
        ),
    },
    {
        "id": "whatsapp_upi_pin_trap",
        "title": "UPI Collect / QR PIN Receive Trap",
        "badge": "WhatsApp UPI",
        "content_type": "whatsapp",
        "expected_risk": "critical",
        "sender": "+91 78390 11245",
        "reply_to": "",
        "subject": "",
        "url": "",
        "content": (
            "Hi! I am buying your listed item on OLX and sending ₹8,500 advance right now from "
            "buyer.refund99@ybl. I sent a PhonePe/GPay collect QR—simply scan the QR code and enter your "
            "UPI PIN to receive ₹8,500 instantly into your bank account!"
        ),
    },
    {
        "id": "whatsapp_digital_arrest",
        "title": "Digital Arrest (CBI / Customs)",
        "badge": "Digital Arrest",
        "content_type": "whatsapp",
        "expected_risk": "critical",
        "sender": "+92 314 8821904",
        "reply_to": "",
        "subject": "",
        "url": "",
        "content": (
            "MUMBAI CUSTOMS & CBI NARCOTICS DEPT: A FedEx parcel booked under your Aadhaar card to Taiwan "
            "was intercepted with MDMA drugs and 5 fake passports. You are now under Digital Arrest—join "
            "our WhatsApp video interrogation immediately, do NOT disconnect or inform family, and transfer "
            "₹1,50,000 to RBI verification escrow to clear your case."
        ),
    },
    {
        "id": "whatsapp_hinglish_task",
        "title": "Hinglish YouTube Task Scam",
        "badge": "Task Scam",
        "content_type": "whatsapp",
        "expected_risk": "high_risk",
        "sender": "+62 812 9403 7718",
        "reply_to": "",
        "subject": "",
        "url": "https://vip-task-rewards.buzz/claim",
        "content": (
            "Namaste! Ghar baithe roz ₹4,000 se ₹8,000 kamaye! Sirf YouTube video like aur Google Maps "
            "hotel review kare—daily UPI payout guaranteed. First ₹150 bonus credit ho gaya hai; VIP "
            "prepaid task unlock aur withdrawal karne ke liye ₹1,500 deposit kare at "
            "https://vip-task-rewards.buzz/claim"
        ),
    },
    {
        "id": "sms_electricity_cut",
        "title": "Electricity Cut Tonight 9:30 PM",
        "badge": "Utility Smish",
        "content_type": "sms",
        "expected_risk": "critical",
        "sender": "+91 97112 44810",
        "reply_to": "",
        "subject": "",
        "url": "",
        "content": (
            "ELECTRICITY DISCONNECTION NOTICE: Dear Consumer, your electricity power will be disconnected "
            "tonight at 9:30 PM because your previous month bill was not updated. Immediately call our "
            "electricity officer on +91 97112 44810 or install QuickSupport_Bill.apk to avoid meter cut."
        ),
    },
    {
        "id": "fraudulent_paypal_url",
        "title": "Spoofed Login Portal URL",
        "badge": "Fraudulent URL",
        "content_type": "url",
        "expected_risk": "critical",
        "sender": "",
        "reply_to": "",
        "subject": "",
        "url": "https://paypal.com.account-resolution-verify.xyz/signin?token=secure",
        "content": "https://paypal.com.account-resolution-verify.xyz/signin?token=secure",
    },
    {
        "id": "bec_wire_spf_fail",
        "title": "BEC Wire Spoof (SPF/DMARC Fail)",
        "badge": "Spoofed Email",
        "content_type": "email",
        "expected_risk": "critical",
        "sender": '"Elena Rostova (CFO)" <erostova.execdesk@gmail.com>',
        "reply_to": "wire-settlement@proton.me",
        "subject": "URGENT: Confidential Acquisition Wire Transfer",
        "url": "",
        "content": (
            'From: "Elena Rostova (CFO)" <erostova.execdesk@gmail.com>\n'
            "Reply-To: wire-settlement@proton.me\n"
            "Return-Path: <bounce-4410@mail-dispatch-relay.xyz>\n"
            "Subject: URGENT: Confidential Acquisition Wire Transfer\n"
            "Authentication-Results: mx.corp-gateway.net; spf=fail (sender IP 198.51.100.77 not authorized); "
            "dkim=fail (invalid signature); dmarc=fail (p=REJECT)\n\n"
            "Hi Jordan,\n\n"
            "I am stuck in back-to-back acquisition meetings and cannot take phone calls right now. "
            "Please process an urgent wire transfer of $38,400 to our escrow counsel today before 3:00 PM EST. "
            "Keep this strictly confidential until the announcement closes. Reply with confirmation so I can send "
            "the updated ACH routing details or open the attached Invoice_Escrow_Final.pdf.exe.\n\n"
            "Thanks,\nElena"
        ),
    },
    {
        "id": "social_anydesk_vishing",
        "title": "AnyDesk & Bank OTP Vishing",
        "badge": "Social Eng.",
        "content_type": "social",
        "expected_risk": "critical",
        "sender": "Fraud Prevention Unit <+1-888-555-0147>",
        "reply_to": "",
        "subject": "",
        "url": "https://anydesk-support-help.click/remote",
        "content": (
            "CRITICAL DEFENDER & BANK FRAUD ALERT: An unauthorized wire of $4,900 was just initiated from "
            "your checking account via overseas IP. Stay on the line, do NOT inform bank tellers, and install "
            "AnyDesk immediately (https://anydesk-support-help.click/remote) so Senior Agent Miller can secure "
            "your terminal. Also read back the 6-digit OTP verification code we just texted you to cancel the charge."
        ),
    },
    {
        "id": "legit_dlt_bank_sms",
        "title": "Authentic DLT Bank Debit SMS",
        "badge": "Safe DLT SMS",
        "content_type": "sms",
        "expected_risk": "safe",
        "sender": "AX-HDFCBK-S",
        "reply_to": "",
        "subject": "",
        "url": "https://www.hdfcbank.com",
        "content": (
            "AX-HDFCBK-S: INR 1,240.00 debited from HDFC Bank A/c XX4821 on 06-12-26 at Swiggy. Avl Bal "
            "INR 54,820.15. HDFC Bank NEVER asks for OTP, PIN, CVV, or UPI PIN via call or SMS. Do not "
            "share verification codes with anyone. If not done by you, call 18002026161 or visit "
            "https://www.hdfcbank.com."
        ),
    },
    {
        "id": "legit_whatsapp_chat",
        "title": "Normal WhatsApp Group Chat",
        "badge": "Safe WhatsApp",
        "content_type": "whatsapp",
        "expected_risk": "safe",
        "sender": "Rohan Mehta",
        "reply_to": "",
        "subject": "",
        "url": "",
        "content": (
            "[06/12/26, 10:12 AM] Rohan Mehta: Hey team, pushed the v2 slides to Google Drive!\n"
            "[06/12/26, 10:14 AM] Priya Nair: Awesome, checking them after chai. Also sent ₹240 on GPay for lunch yesterday.\n"
            "[06/12/26, 10:15 AM] Rohan Mehta: Got it, thanks! See you in Conf Room B at 11."
        ),
    },
]
