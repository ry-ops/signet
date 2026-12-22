# The inline SVG drawings for site/index.html, used by scripts/page.py.
import math

RYOPS_PATH = "M163.493,180.469 L115.321,123.885 C137.657,113.618 153.212,91.047 153.212,64.898 C153.212,29.114 124.1,0 88.315,0 L69.534,0 L43.993,0 L19.801,0 C19.757,0.156 19.707,0.308 19.664,0.463 L0,70.088 L22.217,70.088 L15.127,180.469 L71.548,66.602 L50.893,66.602 L61.189,29.787 L88.315,29.787 C107.675,29.787 123.427,45.538 123.427,64.898 C123.427,84.257 107.675,100.007 88.315,100.007 L61.993,100.007 L48.993,129.794 L76.352,129.794 L119.493,180.469Z"
def ryops(cls="mark", title=""):
    label = f'role="img" aria-label="{title}"' if title else 'aria-hidden="true"'
    return f'<svg class="{cls}" viewBox="0 0 163.493 180.469" {label} focusable="false"><path fill="currentColor" d="{RYOPS_PATH}"/></svg>'

def env(x, y, cls="env"):
    return f'<g class="{cls}"><rect x="{x}" y="{y}" width="80" height="52" rx="5"/><path d="M{x+2} {y+3} L{x+40} {y+30} L{x+78} {y+3}"/></g>'

def wax(cx, cy):
    return (f'<g class="wax"><g class="waxseal"><circle cx="{cx}" cy="{cy}" r="12"/>'
            f'<path d="M{cx-5} {cy} l3.5 3.5 l6.5 -7"/></g></g>')

def verdict(x, y, ok, text, cls, anchor="start"):
    mark = f'<path d="M{x-4} {y} l3 3 l5 -6"/>' if ok else f'<path d="M{x-3.5} {y-3.5} l7 7 M{x+3.5} {y-3.5} l-7 7"/>'
    t = f'<text class="note" x="{x+14}" y="{y+4}">{text}</text>' if text else ''
    return f'<g class="{cls} {"yes" if ok else "no"}"><circle cx="{x}" cy="{y}" r="9"/>{mark}{t}</g>'

def post(cx, top, bottom, label, sub, w=88):
    return (f'<line class="hair" x1="{cx}" y1="{top+24}" x2="{cx}" y2="{bottom}"/>'
            f'<rect class="postcap" x="{cx-w/2}" y="{top}" width="{w}" height="26" rx="13"/>'
            f'<text class="mono" x="{cx}" y="{top+17.5}" text-anchor="middle" font-size="13" font-weight="600" fill="var(--bg)" style="fill:var(--bg)">{label}</text>'
            + (f'<text class="note dim" x="{cx}" y="{bottom+18}" text-anchor="middle">{sub}</text>' if sub else ''))

def hero_wide():
    o = ['<svg class="art wide" viewBox="0 0 1200 400" role="img" aria-labelledby="hw-t hw-d">',
         '<title id="hw-t">Two letters pass the SPF, DKIM and DMARC checks</title>',
         '<desc id="hw-d">A letter from your own mail server is on the SPF list, gets a matching DKIM seal, passes DMARC and lands in the inbox. A forged letter with the same From line is not on the list, has no seal, meets a p=reject policy and is refused.</desc>']
    o.append('<text class="note dim" x="40" y="92">mail sent by your own server</text>')
    o.append('<text class="note acc" x="40" y="242">forged mail, same From line</text>')
    o.append('<line class="lane" x1="120" y1="130" x2="1000" y2="130"/><line class="lane" x1="120" y1="280" x2="1000" y2="280"/>')
    for cx, lab, sub in [(380, "SPF", "is this server on the list?"), (620, "DKIM", "is the seal genuine?"), (860, "DMARC", "what does the owner want?")]:
        o.append(post(cx, 40, 340, lab, sub))
    o.append('<rect class="tray" x="992" y="98" width="96" height="66" rx="10"/><text x="1040" y="88" text-anchor="middle" font-weight="650" font-size="15">Inbox</text>')
    o.append('<rect class="bin" x="992" y="248" width="96" height="66" rx="10"/><text x="1040" y="238" text-anchor="middle" font-weight="650" font-size="15" class="acc">Refused</text>')
    # verdicts: real lane notes under the letter (y 184), fake lane (y 334 would hit sub labels; use 228 above)
    o.append(verdict(342, 186, True, "on the list", "s1"))
    o.append(verdict(582, 186, True, "seal matches", "s2"))
    o.append(verdict(822, 186, True, "aligned: pass", "s3"))
    o.append(verdict(1006, 186, True, "delivered", "s4"))
    o.append(verdict(342, 236, False, "not listed", "s5"))
    o.append(verdict(582, 236, False, "no seal", "s6"))
    o.append(verdict(822, 236, False, "p=reject", "s7"))
    o.append(verdict(1006, 336, False, "refused", "s8"))
    o.append(f'<g class="m-real">{env(40,104)}{wax(80,134)}</g>')
    o.append(f'<g class="m-fake">{env(40,254,"env spoof")}</g>')
    o.append('</svg>')
    return "".join(o)

def hero_narrow():
    o = ['<svg class="art narrow" viewBox="0 0 400 720" role="img" aria-labelledby="hn-t hn-d">',
         '<title id="hn-t">Two letters pass the SPF, DKIM and DMARC checks</title>',
         '<desc id="hn-d">Your own mail passes all three checks and reaches the inbox. A forged letter fails all three and is refused.</desc>']
    o.append('<text class="note dim" x="90" y="28" text-anchor="middle">your server</text><text class="note acc" x="310" y="28" text-anchor="middle">forged</text>')
    o.append('<line class="lane" x1="90" y1="92" x2="90" y2="560"/><line class="lane" x1="310" y1="92" x2="310" y2="560"/>')
    for cy, lab in [(206, "SPF"), (326, "DKIM"), (446, "DMARC")]:
        o.append(f'<line class="hair" x1="30" y1="{cy}" x2="370" y2="{cy}"/><rect class="postcap" x="164" y="{cy-13}" width="72" height="26" rx="13"/>'
                 f'<text class="mono" x="200" y="{cy+4.5}" text-anchor="middle" font-size="13" font-weight="600" style="fill:var(--bg)">{lab}</text>')
    for i, (cy, cls) in enumerate([(206, "s1"), (326, "s2"), (446, "s3")]):
        o.append(verdict(146, cy - 34, True, "", cls))
    for cy, cls in [(206, "s5"), (326, "s6"), (446, "s7")]:
        o.append(verdict(254, cy - 34, False, "", cls))
    o.append('<rect class="tray" x="42" y="550" width="96" height="72" rx="10"/><text x="90" y="650" text-anchor="middle" font-weight="650" font-size="15">Inbox</text>')
    o.append('<rect class="bin" x="262" y="550" width="96" height="72" rx="10"/><text x="310" y="650" text-anchor="middle" font-weight="650" font-size="15" class="acc">Refused</text>')
    o.append(verdict(90, 676, True, "", "s4")); o.append(verdict(310, 676, False, "", "s8"))
    o.append(f'<g class="m-realv">{env(50,40)}{wax(90,70)}</g>')
    o.append(f'<g class="m-fakev">{env(270,40,"env spoof")}</g>')
    o.append('</svg>')
    return "".join(o)

ROWS = [(0,"include:_spf.mail.example"),(1,"include:_netblocks1.mail.example"),(1,"include:_netblocks2.mail.example"),(1,"include:_netblocks3.mail.example"),
        (0,"include:_spf.crm.example"),(1,"include:_spf2.crm.example"),(0,"include:_spf.billing.example"),(0,"include:_spf.helpdesk.example"),
        (0,"mx"),(0,"a"),(0,"include:_spf.survey.example")]

def spf_wide():
    o = ['<svg class="art wide" viewBox="0 0 1200 380" role="img" aria-labelledby="sw-t sw-d">',
         '<title id="sw-t">An SPF record that needs eleven DNS lookups</title>',
         '<desc id="sw-d">Each include, mx and a in the record, and in the records it includes, costs one DNS lookup. The meter fills to ten, the limit, and the eleventh lookup goes over it, so SPF fails for every message.</desc>']
    o.append('<text class="mono" x="40" y="34" font-size="13" font-weight="600">v=spf1 … ~all  <tspan class="dim">at example.com</tspan></text>')
    y0 = 52
    for i, (d, t) in enumerate(ROWS):
        y = y0 + i * 28
        x = 60 + d * 34
        over = " over" if i == 10 else ""
        if d: o.append(f'<path class="branch" d="M{x-22} {y-10} v14 h12"/>')
        o.append(f'<g class="node lkn{over}" style="--i:{i}"><rect x="{x-6}" y="{y-6}" width="{len(t)*7.6+52}" height="24" rx="6"/>'
                 f'<text x="{x+4}" y="{y+10}" class="mono"><tspan font-weight="700" class="{"acc" if i==10 else ""}">{i+1:>2}</tspan>  {t}</text></g>')
    for i in range(11):
        x = 660 + i * 44
        cls = "slot over" if i == 10 else "slot on"
        o.append(f'<rect class="{cls} lk1" style="--i:{i}" x="{x}" y="110" width="36" height="56" rx="6"/>')
        o.append(f'<text class="mono dim" x="{x+18}" y="188" text-anchor="middle" font-size="11">{i+1}</text>')
    o.append('<line class="limit" x1="1100" y1="84" x2="1100" y2="200"/><text class="mono acc" x="1094" y="76" text-anchor="end" font-size="12">limit: 10 lookups</text>')
    o.append('<g class="lkover"><text x="660" y="262" font-size="44" font-weight="700" class="acc">11 lookups</text>'
             '<text x="660" y="296" font-size="16" class="dim">One over the limit, so receivers stop and SPF fails</text>'
             '<text x="660" y="318" font-size="16" class="dim">for every message, even the genuine ones.</text></g>')
    o.append('</svg>')
    return "".join(o)

def spf_narrow():
    o = ['<svg class="art narrow" viewBox="0 0 400 520" role="img" aria-labelledby="sn-t sn-d">',
         '<title id="sn-t">An SPF record that needs eleven DNS lookups</title>',
         '<desc id="sn-d">Eleven lookups fill a meter whose limit is ten; the last one goes over and SPF fails.</desc>']
    for i, (d, t) in enumerate(ROWS):
        y = 30 + i * 26
        x = 20 + d * 22
        short = t.replace(".example", "").replace("include:", "inc:")
        over = " over" if i == 10 else ""
        o.append(f'<g class="node lkn{over}" style="--i:{i}"><rect x="{x}" y="{y-14}" width="{len(short)*7.4+44}" height="22" rx="6"/>'
                 f'<text x="{x+8}" y="{y+1}" class="mono" font-size="11.5"><tspan font-weight="700" class="{"acc" if i==10 else ""}">{i+1}</tspan>  {short}</text></g>')
    for i in range(11):
        x = 22 + i * 33
        cls = "slot over" if i == 10 else "slot on"
        o.append(f'<rect class="{cls} lk1" style="--i:{i}" x="{x}" y="336" width="27" height="40" rx="5"/>')
    o.append('<line class="limit" x1="349" y1="320" x2="349" y2="390"/><text class="mono acc" x="344" y="314" text-anchor="end" font-size="11">limit: 10</text>')
    o.append('<g class="lkover"><text x="22" y="436" font-size="34" font-weight="700" class="acc">11 lookups</text>'
             '<text x="22" y="464" font-size="14" class="dim">One over the limit: SPF fails for</text><text x="22" y="484" font-size="14" class="dim">every message, genuine ones too.</text></g>')
    o.append('</svg>')
    return "".join(o)

def pt(cx, cy, r, a):
    a = math.radians(a); return cx + r*math.sin(a), cy - r*math.cos(a)

def arc(cx, cy, r, a1, a2):
    x1, y1 = pt(cx, cy, r, a1); x2, y2 = pt(cx, cy, r, a2)
    return f'M{x1:.1f} {y1:.1f} A{r} {r} 0 0 1 {x2:.1f} {y2:.1f}'

OUT = [("none", "p=none", "Delivered as usual. You only get reports."),
       ("q", "p=quarantine", "Sent to the spam folder."),
       ("r", "p=reject", "Refused before it reaches anyone.")]

def dial(cx, cy, r, ncls, lab_r, fs):
    o = []
    for (k, a1, a2) in [("none", -88, -32), ("q", -28, 28), ("r", 32, 88)]:
        o.append(f'<path class="dseg {k}" d="{arc(cx,cy,r,a1,a2)}"/>')
    for (lab, a) in [("none", -60), ("quarantine", 0), ("reject", 60)]:
        x, y = pt(cx, cy, lab_r, a)
        o.append(f'<text class="mono" x="{x:.1f}" y="{y:.1f}" text-anchor="middle" font-size="{fs}" font-weight="600">{lab}</text>')
    o.append(f'<g class="{ncls}"><path class="needle" d="M{cx-5} {cy} L{cx} {cy-r+18} L{cx+5} {cy} Z"/></g><circle class="hub" cx="{cx}" cy="{cy}" r="11"/>')
    return "".join(o)

def dmarc_wide():
    o = ['<svg class="art wide" viewBox="0 0 1200 330" role="img" aria-labelledby="dw-t dw-d">',
         '<title id="dw-t">The three DMARC policies</title>',
         '<desc id="dw-d">A dial moves from p=none to p=quarantine to p=reject. With none, mail that fails is delivered and you get reports; with quarantine it goes to spam; with reject it is refused.</desc>']
    o.append(dial(300, 250, 150, "needle-g", 190, 14))
    o.append('<text x="300" y="300" text-anchor="middle" class="note dim">what happens to mail that fails SPF and DKIM</text>')
    for i, (k, p, t) in enumerate(OUT):
        y = 52 + i * 84
        rcls = " r" if k == "r" else ""
        o.append(f'<g class="out{rcls} o{i+1}"><rect x="560" y="{y}" width="600" height="68" rx="12"/>'
                 f'<text x="588" y="{y+30}" class="mono" font-size="15" font-weight="700">{p}</text>'
                 f'<text x="588" y="{y+52}" font-size="15" class="dim">{t}</text>'
                 + verdict(1124, y+34, k == "none", "", "") + '</g>')
    o.append('</svg>')
    return "".join(o)

def dmarc_narrow():
    o = ['<svg class="art narrow" viewBox="0 0 400 500" role="img" aria-labelledby="dn-t dn-d">',
         '<title id="dn-t">The three DMARC policies</title>',
         '<desc id="dn-d">none delivers failing mail and sends reports, quarantine sends it to spam, reject refuses it.</desc>']
    o.append(dial(200, 190, 130, "needle-gn", 160, 12))
    for i, (k, p, t) in enumerate(OUT):
        y = 236 + i * 84
        rcls = " r" if k == "r" else ""
        o.append(f'<g class="out{rcls} o{i+1}"><rect x="16" y="{y}" width="368" height="72" rx="12"/>'
                 f'<text x="34" y="{y+30}" class="mono" font-size="14" font-weight="700">{p}</text>'
                 f'<text x="34" y="{y+54}" font-size="13.5" class="dim">{t}</text></g>')
    o.append('</svg>')
    return "".join(o)

ICONS = {
 "spf": '<rect x="7" y="8" width="30" height="7" rx="2"/><rect x="7" y="18" width="30" height="7" rx="2"/><rect x="7" y="28" width="30" height="7" rx="2"/><circle cx="11" cy="11.5" r="1" class="a"/><circle cx="11" cy="21.5" r="1" class="a"/><circle cx="11" cy="31.5" r="1" class="a"/><g class="scan"><path class="a" d="M4 9.5h36"/></g>',
 "dkim": '<rect x="5" y="20" width="34" height="18" rx="2.5"/><path d="M5.5 21l16.5 10 16.5-10"/><g class="stamp"><circle class="fillacc" cx="22" cy="30" r="5"/><path d="M20 22.5v-8m4 8v-8M17.5 14.5h9"/></g>',
 "dmarc": '<path d="M10 38V10"/><circle cx="10" cy="9" r="2"/><path d="M34 38V22"/><g class="gate"><path class="a" d="M12 30h24M12 26h24"/></g><path d="M5 38h34"/>',
 "extras": '<g class="lock"><rect x="12" y="20" width="20" height="16" rx="3"/><path d="M16 20v-5a6 6 0 0 1 12 0v5"/><circle class="a" cx="22" cy="28" r="2"/></g>',
}
def icon(k):
    return f'<svg class="ico" viewBox="0 0 44 44" aria-hidden="true">{ICONS[k]}</svg>'

def seal_h1():
    return ('<svg class="seal" viewBox="0 0 40 40" aria-hidden="true"><circle cx="20" cy="20" r="18" fill="var(--accent)"/>'
            '<circle cx="20" cy="20" r="12.5" fill="none" stroke="var(--bg)" stroke-opacity=".55" stroke-width="1.4"/>'
            '<path d="M13.5 20.5l4.5 4.5 8.5-10" fill="none" stroke="var(--bg)" stroke-width="3.2" stroke-linecap="round" stroke-linejoin="round"/></svg>')


# ---- How it works: the functions a check runs, each with its test count ----------------------
# Numbers come from scripts/testcounts.mjs, so the drawing can't drift from the tests.
CHECKS = ["checkSpf", "checkDkim", "checkDmarc", "checkMx", "checkMtaStsDns", "checkTlsRpt", "checkBimiDns"]

def _tests(n):
    return f"{n} test" + ("" if n == 1 else "s")

def fnode(x, y, w, name, n, i, cls=""):
    return (f'<g class="fnode{(" " + cls) if cls else ""}" style="--i:{i}"><rect x="{x}" y="{y}" width="{w}" height="40" rx="8"/>'
            f'<text class="mono" x="{x+14}" y="{y+25}" font-size="13" font-weight="600">{name}</text>'
            f'<text class="tcount" x="{x+w-14}" y="{y+25}" text-anchor="end">{_tests(n)}</text></g>')

def fns_wide(tests):
    o = ['<svg class="art wide" viewBox="0 0 1200 430" role="img" aria-labelledby="fw-t fw-d">',
         '<title id="fw-t">The functions that run when you check a domain, and how many tests each has</title>',
         '<desc id="fw-d">A domain goes to makeResolver, which asks public DNS. Seven checks run side by side: '
         + ", ".join(f"{c} ({_tests(tests[c])})" for c in CHECKS)
         + f'. Their results go to scoreReport ({_tests(tests["scoreReport"])}), then extrasGuide ({_tests(tests["extrasGuide"])}), and become your report.</desc>']
    ys = [22 + k * 56 for k in range(len(CHECKS))]
    # wires
    for k, y in enumerate(ys):
        o.append(f'<path class="fwire" d="M262 215 C310 215 310 {y+20} 360 {y+20}"/>')
        o.append(f'<path class="fwire" d="M600 {y+20} C660 {y+20} 660 175 720 175"/>')
    o.append('<path class="fwire" d="M120 150 V195"/>')
    o.append('<path class="fwire" d="M840 195 V245"/><path class="fwire" d="M960 175 H1010"/><path class="fwire" d="M960 265 C985 265 985 230 1010 230"/>')
    o.append('<g class="fnode" style="--i:0"><rect class="dom" x="40" y="110" width="160" height="40" rx="20"/>'
             '<text class="mono" x="120" y="135" text-anchor="middle" font-size="13">example.com</text></g>')
    o.append('<text class="note dim" x="40" y="96">you type a domain</text>')
    o.append(fnode(22, 195, 240, "makeResolver", tests["makeResolver"], 1))
    o.append('<text class="note dim" x="22" y="262">public DNS over HTTPS</text>')
    for k, (c, y) in enumerate(zip(CHECKS, ys)):
        o.append(fnode(360, y, 240, c, tests[c], 2 + k))
    o.append(fnode(720, 155, 240, "scoreReport", tests["scoreReport"], 10, "key"))
    o.append(fnode(720, 245, 240, "extrasGuide", tests["extrasGuide"], 11))
    o.append('<g class="fnode" style="--i:12"><rect class="rep" x="1010" y="140" width="160" height="120" rx="12"/>'
             '<text x="1090" y="182" text-anchor="middle" font-weight="650" font-size="16">Your report</text>'
             '<text class="note dim" x="1090" y="208" text-anchor="middle">score out of 100</text>'
             '<text class="note dim" x="1090" y="228" text-anchor="middle">steps to reach it</text></g>')
    o.append(f'<text class="note dim" x="720" y="330">every name here is a function in the code;</text>')
    o.append(f'<text class="note dim" x="720" y="348">the green number is how many tests call it</text>')
    o.append('</svg>')
    return "".join(o)

def fns_narrow(tests):
    o = ['<svg class="art narrow" viewBox="0 0 400 760" role="img" aria-labelledby="fn-t fn-d">',
         '<title id="fn-t">The functions that run when you check a domain, and how many tests each has</title>',
         '<desc id="fn-d">makeResolver asks public DNS, seven checks run, scoreReport and extrasGuide build your report. Each function shows its number of tests.</desc>']
    o.append('<path class="fwire" d="M30 60 V650"/>')
    o.append('<g class="fnode" style="--i:0"><rect class="dom" x="50" y="10" width="160" height="36" rx="18"/>'
             '<text class="mono" x="130" y="33" text-anchor="middle" font-size="13">example.com</text></g>')
    o.append(fnode(50, 62, 320, "makeResolver", tests["makeResolver"], 1))
    for k, c in enumerate(CHECKS):
        o.append(fnode(50, 130 + k * 52, 320, c, tests[c], 2 + k))
    o.append(fnode(50, 508, 320, "scoreReport", tests["scoreReport"], 10, "key"))
    o.append(fnode(50, 560, 320, "extrasGuide", tests["extrasGuide"], 11))
    o.append('<g class="fnode" style="--i:12"><rect class="rep" x="50" y="620" width="320" height="64" rx="12"/>'
             '<text x="210" y="648" text-anchor="middle" font-weight="650" font-size="15">Your report</text>'
             '<text class="note dim" x="210" y="670" text-anchor="middle">score out of 100, steps to reach it</text></g>')
    o.append('</svg>')
    return "".join(o)
