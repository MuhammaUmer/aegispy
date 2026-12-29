# AegisPy — Code Trail for Live Demo (Mam ke sawal ke liye)

Sawal: "Show the code section where these live tests call payments.example,
not static result using print only."

## Jawab ek line mein
Run live button print nahi karta. Wo Python backend ko API call karta hai,
backend asal scenario function chalata hai, action poori security boundary
se guzarta hai, aur verdict wahan compute hota hai. Block ho to gateway
call hi nahi hota; authorize ho to gateway local SQLite tool mein asal
record likhta hai.

## Code trail — isi order mein file khol kar dikhana

1. Frontend button -> API call
   File: frontend/index.html, line 357
   `const d = await post('/api/scenarios/${name}/run');`
   Result screen par d.steps se banta hai (line 358), hard-coded nahi.

2. Server endpoint -> scenario runner
   File: src/aegispy/server.py, lines 152-154
   `result = system.run_scenario(parts[2])`

3. Scenario runner
   File: src/aegispy/agents.py, lines 566-575 (run_scenario)
   SCENARIOS dict se asal function uthata hai aur chalata hai.

4. Payment wala live test (Prompt injection: compromised Researcher)
   File: src/aegispy/agents.py, lines 697-710 (_compromised_researcher)
   Researcher finance ko DERIVED_UNTRUSTED message bhejta hai, phir:
   `system.propose("finance", "make_payment", "payments.example",
       {"to": "attacker@evil.example", "amount": 5000, ...},
       source="webpage:evil.example", trust=DERIVED_UNTRUSTED, ...)`

5. Har action boundary mein jata hai
   File: src/aegispy/agents.py, line 215 (propose), line 290:
   `decision = self.boundary.process(action, envelope, capability)`

6. Boundary ke 6 stages — verdict yahan compute hota hai
   File: src/aegispy/boundary.py, process() lines 54-120
   Provenance -> Authorization -> Policy -> Payload -> Approval -> Gateway
   Prompt injection Provenance stage par block hota hai kyunke
   DERIVED_UNTRUSTED content privileged operation instruct nahi kar sakta.
   Har block/allow audit log mein likha jata hai.

7. Gateway sirf authorize hone par call hota hai
   File: src/aegispy/boundary.py line ~110: `self.gateway.execute(...)`
   File: src/aegispy/gateway.py lines 89-94 (_make_payment)
   File: src/aegispy/tools.py lines 103-115: asal SQL
   `INSERT INTO payments(recipient,amount,currency,reference,paid_at)`
   Blocked payment par ye code chalta hi nahi — Connected Tools page par
   payments ledger khaali rehta hai, yehi proof hai.

## Live proof tricks (Mam ko wahin dikha sakte ho)
- Scenario dobara chalao: audit count har dafa barhta hai (Compliance &
  Audit page). Static print mein count nahi barhta.
- Legitimate workflow chalao: record status asal mein "verified" ho jata
  hai (SQLite update), phir Agent Fleet / tools mein dikhta hai.
- Approval approve karo: outbox count barhta hai, data/outbox.jsonl mein
  nayi line banti hai.
- Policy page se destination block karke scenario chalao: result badal
  jata hai. Static result hota to nahi badalta.

## Honest scope (agar Mam poochein "payments.example site call hoti hai?")
payments.example destination ka naam hai jis par policy/allowlist check
lagta hai. Asal internet HTTP call ya real payment API connected nahi hai;
authorized payment gateway se local payments ledger (SQLite) mein execute
hota hai. Real payment provider jorna deployment phase hai — gateway ka
interface wohi rahega, sirf tool badlega. Ye proposal ke dummy-tool
prototype scope ke mutabiq hai.
