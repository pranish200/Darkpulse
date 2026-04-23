from fpdf import FPDF
import datetime

def generate_report(domain, risk_score, risk_level, reasons, breaches, pastes, cves):
    pdf = FPDF()
    pdf.add_page()

    # Header
    pdf.set_font("Helvetica", "B", 20)
    pdf.set_text_color(180, 0, 0)
    pdf.cell(0, 10, "DARKPULSE THREAT INTELLIGENCE REPORT", ln=True, align="C")

    pdf.set_font("Helvetica", "", 10)
    pdf.set_text_color(120, 120, 120)
    pdf.cell(0, 8, f"Generated: {datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')}", ln=True, align="C")
    pdf.ln(5)

    # Target
    pdf.set_font("Helvetica", "B", 13)
    pdf.set_text_color(0, 0, 0)
    pdf.cell(0, 10, f"Target Domain: {domain}", ln=True)
    pdf.ln(3)

    # Risk Score
    pdf.set_font("Helvetica", "B", 13)
    pdf.cell(0, 10, f"Risk Score: {risk_score}/100  |  Risk Level: {risk_level}", ln=True)
    pdf.ln(3)

    # Reasons
    pdf.set_font("Helvetica", "B", 12)
    pdf.cell(0, 10, "Threat Reasons:", ln=True)
    pdf.set_font("Helvetica", "", 11)
    for r in reasons:
        pdf.cell(0, 8, f"  -> {r}", ln=True)
    pdf.ln(4)

    # Breaches
    pdf.set_font("Helvetica", "B", 12)
    pdf.cell(0, 10, f"Breaches Found: {len(breaches)}", ln=True)
    pdf.set_font("Helvetica", "", 11)
    for b in breaches:
        pdf.cell(0, 8, f"  Name: {b['name']}", ln=True)
        pdf.cell(0, 8, f"  Date: {b['breach_date']}  |  Records: {str(b['pwn_count'])}", ln=True)
        pdf.cell(0, 8, f"  Source: {b['source']}", ln=True)
        pdf.ln(2)
    pdf.ln(4)

    # Pastes
    pdf.set_font("Helvetica", "B", 12)
    pdf.cell(0, 10, f"Paste Leaks Found: {len(pastes)}", ln=True)
    pdf.set_font("Helvetica", "", 11)
    for p in pastes:
        pdf.cell(0, 8, f"  URL: {p['url']}", ln=True)
        pdf.cell(0, 8, f"  Source: {p['source']}", ln=True)
        pdf.ln(2)
    pdf.ln(4)

    # CVEs
    pdf.set_font("Helvetica", "B", 12)
    pdf.cell(0, 10, f"CVEs Found: {len(cves)}", ln=True)
    pdf.set_font("Helvetica", "", 11)
    for c in cves:
        pdf.cell(0, 8, f"  ID: {c['cve_id']}  |  Score: {c['score']}  |  Severity: {c['severity']}", ln=True)
        pdf.ln(2)

    # Save
    filename = f"darkpulse_report_{domain}_{datetime.datetime.now().strftime('%Y%m%d%H%M%S')}.pdf"
    pdf.output(filename)
    return filename