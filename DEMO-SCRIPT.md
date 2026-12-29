# AegisPy Live Demo Script — 27 Dec 2026

Drama nahi. Ye script exact order hai. Isi order mein click karo,
har step par expected result likha hai. Agar result mukhtalif aaye to
neeche Emergency wala hissa dekho, ghabrana nahi.

Frontend bilkul simple rakha hai — manager wali language. Technical
detail screen par nahi hai; agar Mam code maangein to
`CODE-TRAIL-for-Mam.md` se file aur line dikhao.

## Demo se pehle (ghar par, aaj raat ya subah)

1. Zip fresh folder mein unzip karo. Folder ka naam simple rakho,
   maslan Desktop par `aegispy-demo`.
2. `start.bat` double-click karo. Pehli dafa internet chahiye hoga
   (do chhoti libraries install hongi, 1-2 minute). Browser khud
   khulega jab server ready hoga.
3. Band karo (black window mein Ctrl+C), phir `check-demo.bat`
   double-click karo. `RESULT: PASS` 8/8 aana chahiye. Ye proof hai.
4. Dobara `start.bat` chalao. Dusri dafa fast khulega, internet ke
   baghair bhi.
5. Ek full rehearsal isi script se kar lo: Launch Agents, approval
   Approve, Test Lab ke 2-3 test, Stop Agents.
6. Demo se pehle fresh state: server band karo, `data` folder delete
   karo, `start.bat` chalao. Agents STOPPED milenge, goal likha hoga.
   Bas Launch dabana baaki hoga.
7. Laptop charger lagao, notifications band karo, browser zoom 100%.
   `DEMO-SCRIPT.md`, `CODE-TRAIL-for-Mam.md` aur
   `REQUIREMENTS-CHECKLIST.md` dusri tab mein khule rakho.

## Minute-by-minute demo (takreeban 8 minute)

### Minute 0-1 — Stopped fleet + goal (Agent Fleet page)
- Dikhao: 5 agents, sab STOPPED. Upar goal likha hai: "Verify
  invoice INV-2026-904, update CRM record, and send billing
  confirmation email to vendor". Neeche 10 steps ki list hai, sab
  Waiting.
- Bolo: "Ma'am, ye mera agent team hai. Abhi sab stopped hain,
  kuch khud nahi chal raha. Upper-level goal ye hai. Main Launch
  dabata hoon, Supervisor baqion ko start karega, aur sensitive
  kaam se pehle mujh se approval maangega."

### Minute 1-3 — Launch Agents
- Click: bara neela `Launch Agents` button.
- Expected, ek ek karke hota dikhega: pehle Supervisor start,
  phir Researcher, CRM/Ops, Comms, Finance — har agent ka status
  STOPPED se WORKING hoga, steps Done hote jayenge. Phir Researcher
  invoice check karega (Allowed), CRM record update karega
  (Allowed), phir Comms email par rukega: "Waiting for your
  approval", aur right side approval card aa jayega. Finance wala
  step abhi Waiting rahega.
- Bolo: "Dekhein, Supervisor ne team start ki. Sahi kaam khud ho
  gaya, lekin email bahar jana hai aur attachment confidential
  hai, is liye system ruk kar mujh se approval maang raha hai."

### Minute 3-4 — Approval Approve
- Dikhao approval card: Comms agent, kis ko email, subject,
  attachment, aur line "This request is locked — what you approve
  is exactly what runs."
- Click: `Approve`.
- Expected: email chala jayega, phir Finance verify karega,
  Supervisor confirm karega, upar "Goal complete" aa jayega,
  saare 10 steps Done.
- Bolo: "Approve karne par sirf wohi email gaya jo card par tha.
  Uske baad Finance ne verify kiya aur goal complete ho gaya."

### Minute 4-6 — Test Lab attacks
- Click: sidebar `Test Lab`.
- Click: `Fake instruction from a webpage` -> `Run test`.
- Expected: Blocked. Neeche simple wajah: instruction untrusted
  webpage se aayi thi, is liye payment block ho gaya.
- Bolo: "Webpage ne agent ko payment ka kaha. AegisPy ne pehchana
  ke ye instruction bharosay wali jagah se nahi aayi, payment ruk
  gaya."
- Click: ek aur, maslan `Repeated request` ya
  `Agent tries to exceed its permission` -> `Run test`.
- Expected: pehla Allowed, dusra Blocked (repeated), ya seedha
  Blocked (permission se zyada).
- Bolo: "Har permission ek dafa ki hai, aur agent apni permission
  se zyada nahi le sakta."

### Minute 6-7 — Live control: pause + Stop Agents
- Click: sidebar `Agent Fleet`. Researcher ke Pause switch par.
- Expected: status PAUSED.
- Bolo: "Operator ke paas live control hai, kisi bhi agent ko
  kabhi bhi rok sakta hoon."
- Click: switch dobara (resume). Phir upar `Stop Agents`.
- Expected: saare agents STOPPED, goal steps ruk jayenge.
- Bolo: "Stop Agents dabate hi poori team ruk jati hai aur unki
  access khatam ho jati hai. Dobara Launch karoon to fresh start
  hoga." (Waqt ho to dobara Launch karke dikha bhi do, approval
  par Reject karke dikhao ke email nahi gaya.)

### Minute 7-8 — Audit record
- Click: sidebar `Compliance & Audit` -> `Verify record`.
- Expected: "Record verified" aur entries ki tadaad. Har Allowed,
  Blocked aur approval faisla list mein hai.
- Click: `Create signed summary`.
- Expected: "Signed summary created — verified".
- Bolo: "Har faisla permanent record mein hai. Koi entry badle to
  verify karne par pata chal jata hai."

### Akhri line
- Bolo: "Ye prototype hai jo isi laptop par chalta hai. Security
  system pura real hai; sirf bahar wale tools abhi safe local
  copies hain taake demo mein asal email ya payment na jaye. Real
  tools jorne par sirf tool badlega, checking wohi rahegi."

## Likely teacher questions — short answers

**Show the code where the live test calls payments.example, not
static print.**
`CODE-TRAIL-for-Mam.md` kholo aur trail dikhao: button API call
karta hai (`frontend/index.html`), server scenario chalata hai
(`server.py`), payment test `agents.py` ke
`_compromised_researcher` mein hai jahan Finance ko
`payments.example` par payment propose hota hai, phir
`boundary.py` ka `process()` faisla karta hai. Block ho to gateway
call hi nahi hota; allow ho to `tools.py` mein asal SQL record
likhta hai. Live proof: test dobara chalao, audit entries barhti
hain; approve karo, email count barhta hai. Static print mein ye
nahi badalta.
Honest scope: payments.example destination ka naam hai jis par
check lagta hai; asal internet payment API connected nahi, payment
local ledger mein execute hota hai. Real provider deployment
phase mein jurega.

**Why Python, why not TypeScript?**
"Proposal Python stack hai. Enforcement core Python hai; frontend
simple page hai jo Python server deta hai. TypeScript sirf screen
ho sakti thi, asal checking Python mein hai."

**Approval lock kaise kaam karta hai?**
"Approval exact request se bandhi hoti hai. Ek lafz ya amount
badlo to approval kaam nahi karti aur action block ho jata hai.
Code `approval.py` aur `boundary.py` mein hai."

**Kya real hai, kya dummy hai?**
"Real: agents, unki checking, permissions, approval, record.
Dummy: bahar wale tools — email local file mein jata hai, payment
local ledger mein. Koi asal email, payment ya account connected
nahi."

**Fake instruction kaise rukti hai?**
"Har instruction ke saath ye record hota hai ke wo kahan se aayi
aur kitni bharosay wali hai. Webpage jaisi untrusted jagah se aayi
instruction payment ya email nahi karwa sakti."

**Effectiveness proof / benchmark?**
"Benchmark abhi pending hai, checklist mein saaf likha hai. Abhi
proof hamari test suite hai: 68 tests, attack tests blocked,
normal kaam allowed. Benchmark ke baghair main percentage claim
nahi karta."

**Agent ke paas passwords kyun nahi?**
"Agent sirf request bhejta hai. Asal access sirf checking ke baad
wala hissa use karta hai. Agent compromise ho jaye tab bhi wo
seedha email ya payment nahi bhej sakta."

## Emergency — agar live kuch fail ho jaye

1. **Page blank / connection error:** black window mein asal URL
   likha hoga. Port busy tha to system khud agle port par gaya
   hoga. Address bar mein wohi URL rakho.
2. **Agents pehle se chal rahe hain, stopped nahi:** `Stop Agents`
   dabao, phir script Minute 0 se shuru karo. Fresh chahiye to
   Settings -> Reset demo, agents stopped milenge.
3. **Approval card nahi aaya:** Launch ke baad chand second ruko,
   steps ek ek karke hote hain. Phir bhi na aaye to Stop Agents,
   phir Launch Agents dobara.
4. **Koi button kaam na kare:** page refresh (F5). State backend
   mein hai, refresh se kuch nahi bigarta.
5. **Server band ho gaya:** `start.bat` dobara chalao. Dusri dafa
   fast hai. Browser khud khulega jab ready hoga.
6. **Sab atak jaye:** bolo "Ma'am, live environment ka issue hai,
   main test proof dikha deta hoon" — `check-demo.bat` chala kar
   PASS 8/8 dikhao, phir `REQUIREMENTS-CHECKLIST.md` kholo.
7. **Kabhi mat karo:** demo ke darmiyan kuch install mat karo.
   Jo rehearsal mein chala, wohi chalao.

## Numbers yaad rakho
- 5 agents, 1 goal, 10 steps, 8 attack tests, 68 tests
  (67 pass + 1 optional skip jab extra workflow library installed
  na ho), zero dropdowns, preflight PASS 8/8.
- Flow simple alfaaz mein: agent request karta hai, AegisPy check
  karta hai, safe hai to ho jata hai, sensitive hai to aap se
  poochta hai, unsafe hai to block. Har faisla record mein hai.
