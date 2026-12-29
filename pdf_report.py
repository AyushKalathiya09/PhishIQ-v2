"""Turn a scan result into a small PDF."""
from fpdf import FPDF


def _latin(text):
    # The built-in PDF fonts only cover Latin-1.
    return str(text).encode('latin-1', 'replace').decode('latin-1')


def build_pdf(subject, risk, score, reasons, when):
    pdf = FPDF()
    pdf.set_auto_page_break(True, margin=18)
    pdf.add_page()

    def write(text, size=11, style='', gap=2):
        pdf.set_font('Helvetica', style, size)
        pdf.multi_cell(0, size * 0.55, _latin(text), wrapmode='CHAR',
                       new_x='LMARGIN', new_y='NEXT')
        pdf.ln(gap)

    write('PhishIQ scan report', 18, 'B', 4)
    write(f'Date: {when}')
    write(f'Result: {risk} (score {score} out of 100)', 13, 'B')
    write('Checked', 12, 'B', 0)
    write(subject, 10)
    write('What we found', 12, 'B', 0)
    for reason in reasons or ['No warning signs found']:
        write(f'- {reason}', 11, '', 1)
    pdf.ln(4)
    write('This is an automated check, not proof. To report cyber fraud in India, '
          'call 1930 or visit cybercrime.gov.in.', 9, 'I')
    return bytes(pdf.output())
