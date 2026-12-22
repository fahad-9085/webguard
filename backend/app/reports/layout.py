"""ReportLab styles and vector artwork. All variable text is escaped."""
from xml.sax.saxutils import escape, quoteattr
from urllib.parse import urlsplit

from reportlab.lib.colors import HexColor
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle
from reportlab.platypus import Flowable, Paragraph, Table, TableStyle

NAVY = "#10243B"
TEAL = "#00775F"
SLATE = "#43566E"
RED = "#AC302A"
GOLD = "#945308"
BLUE = "#235E99"
PALE = "#F1F6F9"
WIDTH = A4[0] - 88
COLORS = {"passed": TEAL, "attention": RED, "warning": GOLD, "information": BLUE,
          "not_applicable": SLATE, "unavailable": SLATE, "High": RED, "Medium": GOLD, "Low": BLUE}


def safe(value):
    return escape("".join(c if c.isprintable() else " " for c in str(value)))


def paragraph(value, size=10, color=SLATE, bold=False, after=0, keep=False):
    style = ParagraphStyle("body", fontName="Helvetica-Bold" if bold else "Helvetica",
                           fontSize=size, leading=size * 1.32, textColor=HexColor(color),
                           spaceAfter=after, keepWithNext=keep, splitLongWords=True)
    return Paragraph(safe(value), style)


def link(title, url):
    # Only allow clickable references to developer-controlled documentation hosts.
    allowed = {"developer.mozilla.org", "developers.google.com", "docs.python.org",
               "cheatsheetseries.owasp.org", "www.rfc-editor.org"}
    if urlsplit(url).hostname not in allowed or not url.startswith("https://"):
        return paragraph(title, 9)
    return Paragraph(f'<link href={quoteattr(url)}><u>{safe(title)}</u></link>',
                     ParagraphStyle("link", fontName="Helvetica", fontSize=9.5,
                                    textColor=HexColor(BLUE), leading=13, spaceAfter=3))


def heading(title):
    item = paragraph(title, 14, NAVY, True, after=7, keep=True)
    item.style.spaceBefore = 14
    return item


def table(rows, widths):
    cells = []
    for index, row in enumerate(rows):
        cells.append([cell if isinstance(cell, Flowable) else
                      paragraph(cell, 9, "#FFFFFF" if not index else NAVY, not index)
                      for cell in row])
    result = Table(cells, colWidths=[WIDTH * w for w in widths], repeatRows=1, hAlign="LEFT")
    result.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), HexColor(NAVY)),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [HexColor(PALE), HexColor("#FFFFFF")]),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LEFTPADDING", (0, 0), (-1, -1), 8),
        ("RIGHTPADDING", (0, 0), (-1, -1), 8),
        ("TOPPADDING", (0, 0), (-1, -1), 6),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
        ("LINEBELOW", (0, -1), (-1, -1), 0.5, HexColor("#D8E2E9")),
    ]))
    return result


def page_chrome(canvas, doc, saved):
    canvas.saveState()
    width, height = A4
    canvas.setTitle("WebGuard | Website configuration review")
    canvas.setAuthor("WebGuard")
    canvas.setFillColor(HexColor(TEAL))
    canvas.rect(0, height - 5, width, 5, fill=1, stroke=0)
    canvas.saveState()
    canvas.translate(44, height - 19)
    canvas.scale(.69, -.69)
    path = canvas.beginPath()
    path.moveTo(20, 1)
    path.lineTo(38, 8)
    path.lineTo(38, 20)
    path.curveTo(38, 30, 32, 37, 20, 43)
    path.curveTo(8, 37, 2, 30, 2, 20)
    path.lineTo(2, 8)
    path.close()
    canvas.drawPath(path, fill=1, stroke=0)
    canvas.setLineWidth(3.6)
    canvas.setLineJoin(1)
    canvas.setLineCap(1)
    canvas.setStrokeColor(HexColor("#FFFFFF"))
    canvas.lines([(10,17,15,28),(15,28,20,19),(20,19,25,28),(25,28,30,17)])
    canvas.restoreState()
    canvas.setFont("Helvetica-Bold", 17)
    canvas.setFillColor(HexColor(NAVY))
    canvas.drawString(79, height - 41, "WebGuard")
    canvas.setFont("Helvetica-Bold", 9)
    canvas.setFillColor(HexColor(GOLD if saved.synthetic else TEAL))
    label = "SAMPLE  /  FICTIONAL DATA" if saved.synthetic else "PUBLIC CONFIGURATION REVIEW"
    canvas.drawRightString(width - 44, height - 38, label)
    canvas.setStrokeColor(HexColor("#CFDFE4"))
    canvas.line(44, height - 62, width - 44, height - 62)
    canvas.line(44, 43, width - 44, 43)
    canvas.setFillColor(HexColor(SLATE))
    canvas.setFont("Helvetica", 9)
    canvas.drawString(44, 26, f"{saved.identifier}    /    Educational review")
    canvas.drawRightString(width - 44, 26, f"Page {doc.page}")
    canvas.restoreState()


class ScoreCard(Flowable):
    width, height = WIDTH, 108

    def __init__(self, score):
        super().__init__()
        self.width, self.height = WIDTH, 108
        self.score = score

    def draw(self):
        canvas, score = self.canv, self.score
        canvas.setFillColor(HexColor("#EDF8F5"))
        canvas.roundRect(0, 0, WIDTH, 108, 11, fill=1, stroke=0)
        canvas.setLineWidth(7)
        canvas.setStrokeColor(HexColor("#CDE4DF"))
        canvas.circle(58, 54, 36, fill=0, stroke=1)
        color = SLATE if score.value is None or score.rating == "Provisional score" else (
            TEAL if score.value >= 80 else GOLD if score.value >= 50 else RED)
        if score.value:
            canvas.setStrokeColor(HexColor(color))
            canvas.arc(22, 18, 94, 90, 90, -3.6 * score.value)
        canvas.setFillColor(HexColor(NAVY))
        canvas.setFont("Helvetica-Bold", 21)
        canvas.drawCentredString(58, 53, score.grade or "N/A")
        canvas.setFont("Helvetica", 9)
        canvas.drawCentredString(58, 39, "Grade" if score.grade else "No grade")
        canvas.setFont("Helvetica-Bold", 9)
        canvas.setFillColor(HexColor(TEAL))
        canvas.drawString(119, 78, "CONFIGURATION RATING")
        canvas.setFillColor(HexColor(NAVY))
        canvas.setFont("Helvetica-Bold", 17)
        canvas.drawString(119, 53, "Provisional grade" if score.rating == "Provisional score" else "Configuration grade " + score.grade if score.grade else "Insufficient information")
        canvas.setFont("Helvetica", 10.5)
        canvas.drawString(119, 32, f"Scoring coverage   {score.evaluated} of {score.applicable} checks   /   {score.coverage_percent}%")

        if score.value is not None:
            length = WIDTH - 145
            canvas.setFillColor(HexColor("#CFDFE4"))
            canvas.roundRect(119, 14, length, 6, 3, fill=1, stroke=0)
            fill = length * score.value / 100
            canvas.setFillColor(HexColor(color))
            if fill:
                canvas.roundRect(119, 14, fill, 6, min(fill / 2, 3), fill=1, stroke=0)
            canvas.setFillColor(HexColor(NAVY))
            canvas.roundRect(117 + fill, 11, 4, 12, 2, fill=1, stroke=0)


def panels(*blocks):
    """Equal-width cards with a priority stripe and wrapping text."""
    width = (WIDTH - 10 * (len(blocks) - 1)) / len(blocks)
    cells, widths = [], []
    styles = [("VALIGN", (0, 0), (-1, -1), "TOP")]
    for color, content in blocks:
        if cells:
            cells.append("")
            widths.append(10)
        pos = (len(cells), 0)
        cells.append(content)
        widths.append(width)
        styles.extend([("BACKGROUND", pos, pos, HexColor(PALE)),
                       ("LINEBEFORE", pos, pos, 4, HexColor(color)),
                       ("LEFTPADDING", pos, pos, 12),
                       ("TOPPADDING", pos, pos, 7),
                       ("BOTTOMPADDING", pos, pos, 7)])
    return Table([cells], colWidths=widths, style=TableStyle(styles), hAlign="LEFT")
