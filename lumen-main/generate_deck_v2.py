import os
import sys
from pptx import Presentation
from pptx.util import Inches, Pt
from pptx.dml.color import RGBColor
from pptx.enum.text import PP_ALIGN
from pptx.enum.shapes import MSO_SHAPE

def create_condensed_deck(output_path: str):
    prs = Presentation()
    prs.slide_width = Inches(13.333)
    prs.slide_height = Inches(7.5)
    blank_layout = prs.slide_layouts[6]

    # Theme Colors
    BG_DARK = RGBColor(11, 17, 32)         # #0B1120 Deep Tech Navy
    CARD_BG = RGBColor(19, 29, 51)         # #131D33 Dark Slate Card Fill
    CARD_BORDER = RGBColor(45, 62, 94)     # #2D3E5E Outer Border
    CARD_INNER = RGBColor(26, 39, 68)      # #1A2744 Inner Highlight Fill
    
    CYAN_ACCENT = RGBColor(14, 165, 233)   # #0EA5E9
    CYAN_LIGHT = RGBColor(56, 189, 248)    # #38BDF8
    GREEN_ACCENT = RGBColor(16, 185, 129)  # #10B981
    GREEN_LIGHT = RGBColor(52, 211, 153)   # #34D399
    AMBER_ACCENT = RGBColor(245, 158, 11)  # #F59E0B
    AMBER_LIGHT = RGBColor(251, 191, 36)   # #FBBF24
    PURPLE_ACCENT = RGBColor(129, 140, 248)# #818CF8
    
    TEXT_WHITE = RGBColor(248, 250, 252)   # #F8FAFC
    TEXT_SLATE = RGBColor(203, 213, 225)   # #CBD5E1
    TEXT_MUTED = RGBColor(148, 163, 184)   # #94A3B8
    
    FONT_HEADING = "Segoe UI"
    FONT_BODY = "Segoe UI"

    def set_slide_background(slide):
        bg_shape = slide.shapes.add_shape(
            MSO_SHAPE.RECTANGLE, Inches(0), Inches(0), Inches(13.333), Inches(7.5)
        )
        bg_shape.fill.solid()
        bg_shape.fill.fore_color.rgb = BG_DARK
        bg_shape.line.fill.background()
        return bg_shape

    # =========================================================================
    # SLIDE 1: SUPER BRIEF, HIGH-IMPACT EXECUTIVE OVERVIEW (1-2 Min Talk Track)
    # =========================================================================
    slide1 = prs.slides.add_slide(blank_layout)
    set_slide_background(slide1)

    # Top Right Badge
    badge = slide1.shapes.add_shape(MSO_SHAPE.ROUNDED_RECTANGLE, Inches(10.8), Inches(0.45), Inches(1.733), Inches(0.36))
    badge.fill.solid()
    badge.fill.fore_color.rgb = CARD_INNER
    badge.line.color.rgb = CYAN_ACCENT
    badge.line.width = Pt(1)
    tf_b = badge.text_frame
    p_b = tf_b.paragraphs[0]
    p_b.alignment = PP_ALIGN.CENTER
    p_b.text = "EXECUTIVE BRIEF"
    p_b.font.name = FONT_HEADING
    p_b.font.size = Pt(9.5)
    p_b.font.bold = True
    p_b.font.color.rgb = CYAN_LIGHT

    # Kicker
    kicker_box = slide1.shapes.add_textbox(Inches(0.8), Inches(0.42), Inches(9.5), Inches(0.3))
    tf_k = kicker_box.text_frame
    tf_k.word_wrap = True
    tf_k.margin_left = tf_k.margin_right = tf_k.margin_top = tf_k.margin_bottom = 0
    p_k = tf_k.paragraphs[0]
    p_k.text = "LUMEN • AGENTIC DETECTION ENGINEERING".upper()
    p_k.font.name = FONT_HEADING
    p_k.font.size = Pt(10)
    p_k.font.bold = True
    p_k.font.color.rgb = CYAN_LIGHT

    # Main Title
    title_box = slide1.shapes.add_textbox(Inches(0.8), Inches(0.72), Inches(9.8), Inches(0.55))
    tf_t = title_box.text_frame
    tf_t.word_wrap = True
    tf_t.margin_left = tf_t.margin_right = tf_t.margin_top = tf_t.margin_bottom = 0
    p_t = tf_t.paragraphs[0]
    p_t.text = "AI-Driven Splunk Detection & Playbook Engineering"
    p_t.font.name = FONT_HEADING
    p_t.font.size = Pt(22)
    p_t.font.bold = True
    p_t.font.color.rgb = TEXT_WHITE

    # Subtitle / Core Summary Line
    sub_box = slide1.shapes.add_textbox(Inches(0.8), Inches(1.28), Inches(10.5), Inches(0.35))
    tf_s = sub_box.text_frame
    tf_s.word_wrap = True
    tf_s.margin_left = tf_s.margin_right = tf_s.margin_top = tf_s.margin_bottom = 0
    p_s = tf_s.paragraphs[0]
    p_s.text = "Accelerating high-fidelity Splunk alert creation from hours to minutes using air-gapped local context."
    p_s.font.name = FONT_BODY
    p_s.font.size = Pt(12)
    p_s.font.color.rgb = TEXT_SLATE

    # Subtle Header Rule
    rule = slide1.shapes.add_shape(MSO_SHAPE.RECTANGLE, Inches(0.8), Inches(1.70), Inches(11.733), Inches(0.02))
    rule.fill.solid()
    rule.fill.fore_color.rgb = CARD_BORDER
    rule.line.fill.background()

    # 3 High-Impact Columns: The Problem | What Lumen Does | Business Value & ROI
    col_w = Inches(3.72)
    col_gap = Inches(0.28)
    top_pos = Inches(1.88)
    card_h = Inches(4.30)

    # -------------------------------------------------------------
    # CARD 1: The Challenge (Amber)
    # -------------------------------------------------------------
    c1_left = Inches(0.8)
    card1 = slide1.shapes.add_shape(MSO_SHAPE.ROUNDED_RECTANGLE, c1_left, top_pos, col_w, card_h)
    card1.fill.solid()
    card1.fill.fore_color.rgb = CARD_BG
    card1.line.color.rgb = CARD_BORDER
    card1.line.width = Pt(1)

    c1_bar = slide1.shapes.add_shape(MSO_SHAPE.RECTANGLE, c1_left, top_pos, col_w, Inches(0.08))
    c1_bar.fill.solid()
    c1_bar.fill.fore_color.rgb = AMBER_ACCENT
    c1_bar.line.fill.background()

    tb1 = slide1.shapes.add_textbox(c1_left + Inches(0.25), top_pos + Inches(0.22), col_w - Inches(0.5), card_h - Inches(0.4))
    tf1 = tb1.text_frame
    tf1.word_wrap = True
    tf1.margin_left = tf1.margin_right = tf1.margin_top = tf1.margin_bottom = 0

    p = tf1.paragraphs[0]
    p.text = "THE PROBLEM"
    p.font.name = FONT_HEADING
    p.font.size = Pt(10)
    p.font.bold = True
    p.font.color.rgb = AMBER_LIGHT

    p = tf1.add_paragraph()
    p.text = "Manual, Slow & Fragmented"
    p.font.name = FONT_HEADING
    p.font.size = Pt(14)
    p.font.bold = True
    p.font.color.rgb = TEXT_WHITE
    p.space_after = Pt(14)

    prob_items = [
        ("High Labor Cost:", "Takes ~3 hours (~$600) per alert to write SPL, configure props/transforms, and draft triage playbooks."),
        ("Generic AI Hallucinates:", "Standard LLMs guess nonexistent fields, wrong indexes, and broken macros because they lack local configs."),
        ("Air-Gap Constraints:", "Strict enterprise security prohibits sending proprietary logs or host data to commercial public clouds.")
    ]

    for title, desc in prob_items:
        p = tf1.add_paragraph()
        run_t = p.add_run()
        run_t.text = "• " + title + " "
        run_t.font.bold = True
        run_t.font.size = Pt(10)
        run_t.font.color.rgb = TEXT_WHITE
        run_t.font.name = FONT_BODY

        run_d = p.add_run()
        run_d.text = desc
        run_d.font.bold = False
        run_d.font.size = Pt(9.5)
        run_d.font.color.rgb = TEXT_SLATE
        run_d.font.name = FONT_BODY
        p.space_after = Pt(10)

    # -------------------------------------------------------------
    # CARD 2: The Solution (Cyan)
    # -------------------------------------------------------------
    c2_left = c1_left + col_w + col_gap
    card2 = slide1.shapes.add_shape(MSO_SHAPE.ROUNDED_RECTANGLE, c2_left, top_pos, col_w, card_h)
    card2.fill.solid()
    card2.fill.fore_color.rgb = CARD_BG
    card2.line.color.rgb = CARD_BORDER
    card2.line.width = Pt(1)

    c2_bar = slide1.shapes.add_shape(MSO_SHAPE.RECTANGLE, c2_left, top_pos, col_w, Inches(0.08))
    c2_bar.fill.solid()
    c2_bar.fill.fore_color.rgb = CYAN_ACCENT
    c2_bar.line.fill.background()

    tb2 = slide1.shapes.add_textbox(c2_left + Inches(0.25), top_pos + Inches(0.22), col_w - Inches(0.5), card_h - Inches(0.4))
    tf2 = tb2.text_frame
    tf2.word_wrap = True
    tf2.margin_left = tf2.margin_right = tf2.margin_top = tf2.margin_bottom = 0

    p = tf2.paragraphs[0]
    p.text = "WHAT LUMEN DOES"
    p.font.name = FONT_HEADING
    p.font.size = Pt(10)
    p.font.bold = True
    p.font.color.rgb = CYAN_LIGHT

    p = tf2.add_paragraph()
    p.text = "Context-Grounded AI IDE"
    p.font.name = FONT_HEADING
    p.font.size = Pt(14)
    p.font.bold = True
    p.font.color.rgb = TEXT_WHITE
    p.space_after = Pt(14)

    sol_items = [
        ("Ingests Local Splunk Files:", "Directly reads inputs, props, transforms, lookups, and sample logs to map real fields and routing."),
        ("Strict Air-Gapped Sandbox:", "Agent is locked to 5 offline local tools; zero telemetry leaves the environment."),
        ("Gap Analysis & Co-Pilot:", "Scans active data feeds against MITRE ATT&CK to propose alerts, write SPL, and pair SOC playbooks.")
    ]

    for title, desc in sol_items:
        p = tf2.add_paragraph()
        run_t = p.add_run()
        run_t.text = "• " + title + " "
        run_t.font.bold = True
        run_t.font.size = Pt(10)
        run_t.font.color.rgb = TEXT_WHITE
        run_t.font.name = FONT_BODY

        run_d = p.add_run()
        run_d.text = desc
        run_d.font.bold = False
        run_d.font.size = Pt(9.5)
        run_d.font.color.rgb = TEXT_SLATE
        run_d.font.name = FONT_BODY
        p.space_after = Pt(10)

    # -------------------------------------------------------------
    # CARD 3: Business Value & ROI (Emerald)
    # -------------------------------------------------------------
    c3_left = c2_left + col_w + col_gap
    card3 = slide1.shapes.add_shape(MSO_SHAPE.ROUNDED_RECTANGLE, c3_left, top_pos, col_w, card_h)
    card3.fill.solid()
    card3.fill.fore_color.rgb = CARD_BG
    card3.line.color.rgb = CARD_BORDER
    card3.line.width = Pt(1)

    c3_bar = slide1.shapes.add_shape(MSO_SHAPE.RECTANGLE, c3_left, top_pos, col_w, Inches(0.08))
    c3_bar.fill.solid()
    c3_bar.fill.fore_color.rgb = GREEN_ACCENT
    c3_bar.line.fill.background()

    tb3 = slide1.shapes.add_textbox(c3_left + Inches(0.25), top_pos + Inches(0.22), col_w - Inches(0.5), card_h - Inches(0.4))
    tf3 = tb3.text_frame
    tf3.word_wrap = True
    tf3.margin_left = tf3.margin_right = tf3.margin_top = tf3.margin_bottom = 0

    p = tf3.paragraphs[0]
    p.text = "BUSINESS IMPACT"
    p.font.name = FONT_HEADING
    p.font.size = Pt(10)
    p.font.bold = True
    p.font.color.rgb = GREEN_LIGHT

    p = tf3.add_paragraph()
    p.text = "$600+ Net Value Per Rule"
    p.font.name = FONT_HEADING
    p.font.size = Pt(14)
    p.font.bold = True
    p.font.color.rgb = TEXT_WHITE
    p.space_after = Pt(14)

    roi_items = [
        ("Measurable Cost Savings:", "$400 saved per alert draft (2 hrs) + $200 per SOC playbook (1 hr), tracked live in session."),
        ("Zero-Hallucination SPL:", "100% syntactic & environment accuracy; every query targets verified indexes and active sourcetypes."),
        ("1-Click Splunk Export:", "Instantly generates deployable .spl/.zip packages, Deploy-To-Splunk.bat, and synthetic test events.")
    ]

    for title, desc in roi_items:
        p = tf3.add_paragraph()
        run_t = p.add_run()
        run_t.text = "• " + title + " "
        run_t.font.bold = True
        run_t.font.size = Pt(10)
        run_t.font.color.rgb = TEXT_WHITE
        run_t.font.name = FONT_BODY

        run_d = p.add_run()
        run_d.text = desc
        run_d.font.bold = False
        run_d.font.size = Pt(9.5)
        run_d.font.color.rgb = TEXT_SLATE
        run_d.font.name = FONT_BODY
        p.space_after = Pt(10)

    # -------------------------------------------------------------
    # Bottom Demo Transition Strip
    # -------------------------------------------------------------
    strip = slide1.shapes.add_shape(MSO_SHAPE.ROUNDED_RECTANGLE, Inches(0.8), Inches(6.35), Inches(11.733), Inches(0.72))
    strip.fill.solid()
    strip.fill.fore_color.rgb = CARD_INNER
    strip.line.color.rgb = CYAN_ACCENT
    strip.line.width = Pt(1)

    tf_st = strip.text_frame
    tf_st.word_wrap = True
    tf_st.margin_left = Inches(0.2)
    tf_st.margin_right = Inches(0.2)
    tf_st.margin_top = Inches(0.12)
    tf_st.margin_bottom = Inches(0.08)

    p_s1 = tf_st.paragraphs[0]
    run_dl = p_s1.add_run()
    run_dl.text = "HANDS-ON DEMO WORKFLOW:  "
    run_dl.font.name = FONT_HEADING
    run_dl.font.bold = True
    run_dl.font.size = Pt(10)
    run_dl.font.color.rgb = CYAN_LIGHT

    run_pipe = p_s1.add_run()
    run_pipe.text = "1. Ingest Splunk Context  →  2. Run Gap Analysis  →  3. Co-Pilot Tailoring  →  4. 1-Click Splunk App Build"
    run_pipe.font.name = FONT_HEADING
    run_pipe.font.bold = True
    run_pipe.font.size = Pt(10.5)
    run_pipe.font.color.rgb = TEXT_WHITE

    # =========================================================================
    # SLIDE 2: BLANK SLIDE (Consistent dark theme for user to fill in)
    # =========================================================================
    slide2 = prs.slides.add_slide(blank_layout)
    set_slide_background(slide2)

    # Save presentation
    prs.save(output_path)
    print(f"Condensed 2-slide presentation successfully saved to: {output_path}")

if __name__ == "__main__":
    out_file = r"C:\Users\e490964\Downloads\Devin\lumen-main\Lumen_Tool_Overview.pptx"
    create_condensed_deck(out_file)
