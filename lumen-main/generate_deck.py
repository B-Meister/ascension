import os
import sys
from pptx import Presentation
from pptx.util import Inches, Pt
from pptx.dml.color import RGBColor
from pptx.enum.text import PP_ALIGN, MSO_ANCHOR
from pptx.enum.shapes import MSO_SHAPE

def create_deck(output_path: str):
    prs = Presentation()
    prs.slide_width = Inches(13.333)
    prs.slide_height = Inches(7.5)
    blank_layout = prs.slide_layouts[6]  # completely blank

    # Color Palette Definitions
    BG_DARK = RGBColor(11, 17, 32)         # #0B1120 Deep Tech Navy
    CARD_BG = RGBColor(19, 29, 51)         # #131D33 Dark Slate Card Fill
    CARD_BORDER = RGBColor(45, 62, 94)     # #2D3E5E Outer Border
    CARD_INNER = RGBColor(26, 39, 68)      # #1A2744 Inner Container Fill
    INNER_BORDER = RGBColor(51, 65, 85)    # #334155 Inner Border
    
    CYAN_ACCENT = RGBColor(14, 165, 233)   # #0EA5E9 Primary Tech Blue
    CYAN_LIGHT = RGBColor(56, 189, 248)    # #38BDF8 Highlight Cyan
    GREEN_ACCENT = RGBColor(16, 185, 129)  # #10B981 Emerald ROI / Success
    GREEN_LIGHT = RGBColor(52, 211, 153)   # #34D399
    AMBER_ACCENT = RGBColor(245, 158, 11)  # #F59E0B Warning / Challenge
    AMBER_LIGHT = RGBColor(251, 191, 36)   # #FBBF24
    PURPLE_ACCENT = RGBColor(129, 140, 248)# #818CF8 AI / Intelligence
    PURPLE_LIGHT = RGBColor(165, 180, 252) # #A5B4FC
    
    TEXT_WHITE = RGBColor(248, 250, 252)   # #F8FAFC Heading text
    TEXT_SLATE = RGBColor(203, 213, 225)   # #CBD5E1 Body text
    TEXT_MUTED = RGBColor(148, 163, 184)   # #94A3B8 Secondary captions
    
    FONT_HEADING = "Segoe UI"
    FONT_BODY = "Segoe UI"
    FONT_CODE = "Consolas"

    def set_slide_background(slide):
        bg_shape = slide.shapes.add_shape(
            MSO_SHAPE.RECTANGLE, Inches(0), Inches(0), Inches(13.333), Inches(7.5)
        )
        bg_shape.fill.solid()
        bg_shape.fill.fore_color.rgb = BG_DARK
        bg_shape.line.fill.background()
        return bg_shape

    def add_header(slide, kicker_text: str, title_text: str, subtitle_text: str, slide_num_str: str, tag_text: str = "ENTERPRISE AIR-GAPPED"):
        # Tag / Badge top right
        badge = slide.shapes.add_shape(MSO_SHAPE.ROUNDED_RECTANGLE, Inches(10.7), Inches(0.42), Inches(1.833), Inches(0.36))
        badge.fill.solid()
        badge.fill.fore_color.rgb = CARD_INNER
        badge.line.color.rgb = CYAN_ACCENT
        badge.line.width = Pt(1)
        tf_b = badge.text_frame
        p_b = tf_b.paragraphs[0]
        p_b.alignment = PP_ALIGN.CENTER
        p_b.text = slide_num_str
        p_b.font.name = FONT_HEADING
        p_b.font.size = Pt(9.5)
        p_b.font.bold = True
        p_b.font.color.rgb = CYAN_LIGHT

        # Kicker / Badge
        kicker_box = slide.shapes.add_textbox(Inches(0.8), Inches(0.4), Inches(9.5), Inches(0.32))
        tf_k = kicker_box.text_frame
        tf_k.word_wrap = True
        tf_k.margin_left = tf_k.margin_right = tf_k.margin_top = tf_k.margin_bottom = 0
        p_k = tf_k.paragraphs[0]
        p_k.text = kicker_text.upper()
        p_k.font.name = FONT_HEADING
        p_k.font.size = Pt(9.5)
        p_k.font.bold = True
        p_k.font.color.rgb = CYAN_LIGHT

        # Main Title
        title_box = slide.shapes.add_textbox(Inches(0.8), Inches(0.70), Inches(9.8), Inches(0.55))
        tf_t = title_box.text_frame
        tf_t.word_wrap = True
        tf_t.margin_left = tf_t.margin_right = tf_t.margin_top = tf_t.margin_bottom = 0
        p_t = tf_t.paragraphs[0]
        p_t.text = title_text
        p_t.font.name = FONT_HEADING
        p_t.font.size = Pt(21)
        p_t.font.bold = True
        p_t.font.color.rgb = TEXT_WHITE

        # Subtitle
        sub_box = slide.shapes.add_textbox(Inches(0.8), Inches(1.24), Inches(10.5), Inches(0.35))
        tf_s = sub_box.text_frame
        tf_s.word_wrap = True
        tf_s.margin_left = tf_s.margin_right = tf_s.margin_top = tf_s.margin_bottom = 0
        p_s = tf_s.paragraphs[0]
        p_s.text = subtitle_text
        p_s.font.name = FONT_BODY
        p_s.font.size = Pt(11)
        p_s.font.color.rgb = TEXT_MUTED

        # Subtle Header Rule
        rule = slide.shapes.add_shape(MSO_SHAPE.RECTANGLE, Inches(0.8), Inches(1.64), Inches(11.733), Inches(0.02))
        rule.fill.solid()
        rule.fill.fore_color.rgb = CARD_BORDER
        rule.line.fill.background()

    # =========================================================================
    # SLIDE 1: Executive Overview: Purpose, Mission & Core Architecture
    # =========================================================================
    slide1 = prs.slides.add_slide(blank_layout)
    set_slide_background(slide1)
    add_header(
        slide1,
        kicker_text="LUMEN DETECTION ENGINEERING WORKSPACE • LM AI AGENT PLATFORM",
        title_text="Executive Overview: Purpose, Architecture & Strategic Value",
        subtitle_text="Empowering Cyber Defense teams to build, validate, and package context-grounded Splunk detections at scale.",
        slide_num_str="SLIDE 01 / 03"
    )

    col_width = Inches(3.72)
    col_gap = Inches(0.28)
    top_pos = Inches(1.82)
    card_h = Inches(4.70)

    # CARD 1: The Detection Challenge
    c1_left = Inches(0.8)
    card1 = slide1.shapes.add_shape(MSO_SHAPE.ROUNDED_RECTANGLE, c1_left, top_pos, col_width, card_h)
    card1.fill.solid()
    card1.fill.fore_color.rgb = CARD_BG
    card1.line.color.rgb = CARD_BORDER
    card1.line.width = Pt(1)

    c1_bar = slide1.shapes.add_shape(MSO_SHAPE.RECTANGLE, c1_left, top_pos, col_width, Inches(0.08))
    c1_bar.fill.solid()
    c1_bar.fill.fore_color.rgb = AMBER_ACCENT
    c1_bar.line.fill.background()

    tb1 = slide1.shapes.add_textbox(c1_left + Inches(0.25), top_pos + Inches(0.2), col_width - Inches(0.5), card_h - Inches(0.35))
    tf1 = tb1.text_frame
    tf1.word_wrap = True
    tf1.margin_left = tf1.margin_right = tf1.margin_top = tf1.margin_bottom = 0

    p = tf1.paragraphs[0]
    p.text = "THE SOC BOTTLENECK"
    p.font.name = FONT_HEADING
    p.font.size = Pt(10.5)
    p.font.bold = True
    p.font.color.rgb = AMBER_LIGHT

    p = tf1.add_paragraph()
    p.text = "Operational Friction in Splunk Engineering"
    p.font.name = FONT_HEADING
    p.font.size = Pt(13.5)
    p.font.bold = True
    p.font.color.rgb = TEXT_WHITE
    p.space_after = Pt(10)

    challenges = [
        ("High Time & Labor Expense:", "Building, verifying, and tuning a single high-fidelity detection query averages 2 hours (~$400), with another 1 hour (~$200) required to author standard SOC triage playbooks."),
        ("The 'Hallucination' Trap:", "Generic commercial LLMs hallucinate non-existent fields, bogus sourcetypes, invalid indexes, and unoptimized wildcards because they lack internal environment context."),
        ("Siloed Configuration Debt:", "Crucial telemetry knowledge is fragmented across inputs.conf, props.conf, transforms.conf, macros, and host asset lists, causing blind spots and rule duplication."),
        ("Air-Gapped & Defense Restraints:", "Enterprise programs cannot expose proprietary log schemas, interface documents (ICDs), or internal host inventories to external public cloud LLM endpoints.")
    ]

    for title, desc in challenges:
        p = tf1.add_paragraph()
        run_t = p.add_run()
        run_t.text = "• " + title + " "
        run_t.font.bold = True
        run_t.font.size = Pt(9.5)
        run_t.font.color.rgb = TEXT_WHITE
        run_t.font.name = FONT_BODY

        run_d = p.add_run()
        run_d.text = desc
        run_d.font.bold = False
        run_d.font.size = Pt(9)
        run_d.font.color.rgb = TEXT_SLATE
        run_d.font.name = FONT_BODY
        p.space_after = Pt(6)

    # CARD 2: The Lumen Solution
    c2_left = c1_left + col_width + col_gap
    card2 = slide1.shapes.add_shape(MSO_SHAPE.ROUNDED_RECTANGLE, c2_left, top_pos, col_width, card_h)
    card2.fill.solid()
    card2.fill.fore_color.rgb = CARD_BG
    card2.line.color.rgb = CARD_BORDER
    card2.line.width = Pt(1)

    c2_bar = slide1.shapes.add_shape(MSO_SHAPE.RECTANGLE, c2_left, top_pos, col_width, Inches(0.08))
    c2_bar.fill.solid()
    c2_bar.fill.fore_color.rgb = CYAN_ACCENT
    c2_bar.line.fill.background()

    tb2 = slide1.shapes.add_textbox(c2_left + Inches(0.25), top_pos + Inches(0.2), col_width - Inches(0.5), card_h - Inches(0.35))
    tf2 = tb2.text_frame
    tf2.word_wrap = True
    tf2.margin_left = tf2.margin_right = tf2.margin_top = tf2.margin_bottom = 0

    p = tf2.paragraphs[0]
    p.text = "THE LUMEN PLATFORM"
    p.font.name = FONT_HEADING
    p.font.size = Pt(10.5)
    p.font.bold = True
    p.font.color.rgb = CYAN_LIGHT

    p = tf2.add_paragraph()
    p.text = "Context-Grounded Agentic Engineering"
    p.font.name = FONT_HEADING
    p.font.size = Pt(13.5)
    p.font.bold = True
    p.font.color.rgb = TEXT_WHITE
    p.space_after = Pt(10)

    solutions = [
        ("Local Splunk RAG Context Engine:", "Directly parses and cross-indexes local indexes.conf, inputs.conf, props/transforms extractions, macros, lookup CSVs, and sample logs into an in-memory knowledge graph."),
        ("Strict 5-Tool Air-Gapped Harness:", "The enterprise LM AI agent is restricted to strictly local, offline tools (search_context_regex, read_context_file, upsert_alert_card) with zero data exfiltration."),
        ("Automated Telemetry Gap Analysis:", "Evaluates active data feeds against existing savedsearches.conf and MITRE ATT&CK coverage layers to uncover detection gaps without duplicating coverage."),
        ("Built-In SOC Analyst Playbooks:", "Every generated detection includes an integrated 4-step triage workflow (Validation, Investigation, Scoping, Containment) stored in query lookups.")
    ]

    for title, desc in solutions:
        p = tf2.add_paragraph()
        run_t = p.add_run()
        run_t.text = "• " + title + " "
        run_t.font.bold = True
        run_t.font.size = Pt(9.5)
        run_t.font.color.rgb = TEXT_WHITE
        run_t.font.name = FONT_BODY

        run_d = p.add_run()
        run_d.text = desc
        run_d.font.bold = False
        run_d.font.size = Pt(9)
        run_d.font.color.rgb = TEXT_SLATE
        run_d.font.name = FONT_BODY
        p.space_after = Pt(6)

    # CARD 3: Business Impact & ROI
    c3_left = c2_left + col_width + col_gap
    card3 = slide1.shapes.add_shape(MSO_SHAPE.ROUNDED_RECTANGLE, c3_left, top_pos, col_width, card_h)
    card3.fill.solid()
    card3.fill.fore_color.rgb = CARD_BG
    card3.line.color.rgb = CARD_BORDER
    card3.line.width = Pt(1)

    c3_bar = slide1.shapes.add_shape(MSO_SHAPE.RECTANGLE, c3_left, top_pos, col_width, Inches(0.08))
    c3_bar.fill.solid()
    c3_bar.fill.fore_color.rgb = GREEN_ACCENT
    c3_bar.line.fill.background()

    tb3 = slide1.shapes.add_textbox(c3_left + Inches(0.25), top_pos + Inches(0.2), col_width - Inches(0.5), card_h - Inches(0.35))
    tf3 = tb3.text_frame
    tf3.word_wrap = True
    tf3.margin_left = tf3.margin_right = tf3.margin_top = tf3.margin_bottom = 0

    p = tf3.paragraphs[0]
    p.text = "EXECUTIVE VALUE & ROI"
    p.font.name = FONT_HEADING
    p.font.size = Pt(10.5)
    p.font.bold = True
    p.font.color.rgb = GREEN_LIGHT

    p = tf3.add_paragraph()
    p.text = "Measurable Velocity, Cost & Quality Gains"
    p.font.name = FONT_HEADING
    p.font.size = Pt(13.5)
    p.font.bold = True
    p.font.color.rgb = TEXT_WHITE
    p.space_after = Pt(8)

    # High-Impact Stat Banner Box inside Card 3
    roi_box = slide1.shapes.add_shape(MSO_SHAPE.ROUNDED_RECTANGLE, c3_left + Inches(0.2), top_pos + Inches(0.85), col_width - Inches(0.4), Inches(1.15))
    roi_box.fill.solid()
    roi_box.fill.fore_color.rgb = CARD_INNER
    roi_box.line.color.rgb = GREEN_ACCENT
    roi_box.line.width = Pt(1.5)
    tf_roi = roi_box.text_frame
    tf_roi.word_wrap = True
    tf_roi.margin_left = tf_roi.margin_right = Inches(0.12)
    tf_roi.margin_top = Inches(0.08)
    tf_roi.margin_bottom = Inches(0.05)
    
    p_r1 = tf_roi.paragraphs[0]
    p_r1.text = "$600+ Net Savings Per Rule"
    p_r1.font.name = FONT_HEADING
    p_r1.font.size = Pt(14)
    p_r1.font.bold = True
    p_r1.font.color.rgb = GREEN_LIGHT
    
    p_r2 = tf_roi.add_paragraph()
    p_r2.text = "$400 saved per alert draft (2 hrs) + $200 saved per SOC playbook (1 hr). Verified by real-time session financial telemetry."
    p_r2.font.name = FONT_BODY
    p_r2.font.size = Pt(8.5)
    p_r2.font.color.rgb = TEXT_SLATE

    tb3_lower = slide1.shapes.add_textbox(c3_left + Inches(0.25), top_pos + Inches(2.15), col_width - Inches(0.5), card_h - Inches(2.25))
    tf3_l = tb3_lower.text_frame
    tf3_l.word_wrap = True
    tf3_l.margin_left = tf3_l.margin_right = tf3_l.margin_top = tf3_l.margin_bottom = 0

    impacts = [
        ("Zero-Hallucination SPL:", "Guaranteed syntactic and environmental accuracy; every search command binds to real indexes, verified sourcetypes, and active inputs."),
        ("1-Click Production Packaging:", "Exports complete, compliant Splunk Apps (.spl & .zip) containing default/app.conf, savedsearches, transforms, lookups, and silent deploy CLI scripts."),
        ("Pre-Production Synthetic Testing:", "Generates live simulator test files (.stash_hec) and verification guides (| makeresults) to test alerts without touching live mission data.")
    ]

    for idx, (title, desc) in enumerate(impacts):
        p = tf3_l.paragraphs[0] if idx == 0 else tf3_l.add_paragraph()
        run_t = p.add_run()
        run_t.text = "• " + title + " "
        run_t.font.bold = True
        run_t.font.size = Pt(9.5)
        run_t.font.color.rgb = TEXT_WHITE
        run_t.font.name = FONT_BODY

        run_d = p.add_run()
        run_d.text = desc
        run_d.font.bold = False
        run_d.font.size = Pt(9)
        run_d.font.color.rgb = TEXT_SLATE
        run_d.font.name = FONT_BODY
        p.space_after = Pt(6)

    # Bottom Callout Banner for Slide 1
    bot_banner = slide1.shapes.add_shape(MSO_SHAPE.ROUNDED_RECTANGLE, Inches(0.8), Inches(6.65), Inches(11.733), Inches(0.52))
    bot_banner.fill.solid()
    bot_banner.fill.fore_color.rgb = CARD_INNER
    bot_banner.line.color.rgb = CYAN_ACCENT
    bot_banner.line.width = Pt(1)
    tf_bb = bot_banner.text_frame
    tf_bb.word_wrap = True
    tf_bb.margin_left = Inches(0.2)
    tf_bb.margin_right = Inches(0.2)
    tf_bb.margin_top = Inches(0.08)
    tf_bb.margin_bottom = Inches(0.05)
    p_bb = tf_bb.paragraphs[0]
    run_k = p_bb.add_run()
    run_k.text = "CORE MISSION: "
    run_k.font.bold = True
    run_k.font.size = Pt(9.5)
    run_k.font.color.rgb = CYAN_LIGHT
    run_c = p_bb.add_run()
    run_c.text = "Bridge raw telemetry and production Splunk detections via air-gapped AI — compressing alert engineering cycles from weeks to minutes while ensuring zero telemetry leakage."
    run_c.font.size = Pt(9)
    run_c.font.color.rgb = TEXT_SLATE

    # =========================================================================
    # SLIDE 2: How to Use Lumen: 5-Stage Operational Workflow
    # =========================================================================
    slide2 = prs.slides.add_slide(blank_layout)
    set_slide_background(slide2)
    add_header(
        slide2,
        kicker_text="OPERATIONAL GUIDE • DETECTION ENGINEERING LIFECYCLE",
        title_text="How to Use Lumen: 5-Stage Operational Workflow",
        subtitle_text="Step-by-step methodology for turning raw Splunk configs and telemetry evidence into verified production detections.",
        slide_num_str="SLIDE 02 / 03"
    )

    step_w = Inches(2.18)
    step_gap = Inches(0.20)
    step_top = Inches(1.82)
    step_h = Inches(5.35)

    stages = [
        {
            "num": "01",
            "kicker": "AUTHENTICATION",
            "title": "Connect Lumen",
            "color": CYAN_ACCENT,
            "badge": "Wizard Step 1",
            "bullets": [
                ("Launch Tool:", "Execute Start-App.bat to spin up the local server (127.0.0.1:8765) and zero-dependency web interface."),
                ("Configure Token:", "Provide approved LM AI Bearer Token, Agent ID, and Organization in Setup or Settings modal."),
                ("Air-Gapped Safety:", "Credentials remain secured in server process memory; no tokens are stored in unencrypted client assets.")
            ],
            "output_label": "STAGE OUTPUT",
            "output_val": "Authenticated Local Session"
        },
        {
            "num": "02",
            "kicker": "CONTEXT MAPPING",
            "title": "Ingest Telemetry",
            "color": PURPLE_ACCENT,
            "badge": "Wizard Step 2",
            "bullets": [
                ("Drag & Drop Apps:", "Drop a Splunk app directory or use 'Smart Folder' to ingest etc/apps/* or etc/system/local."),
                ("Parse 6 Core Specs:", "Auto-extracts indexes, inputs (active vs disabled), props, transforms, macros, and existing savedsearches."),
                ("Specifics Checklist:", "Interactive checklist confirms readiness and prompts for sample raw logs if field extractions are absent.")
            ],
            "output_label": "STAGE OUTPUT",
            "output_val": "Telemetry Knowledge Graph"
        },
        {
            "num": "03",
            "kicker": "INTELLIGENCE",
            "title": "Run Gap Analysis",
            "color": AMBER_ACCENT,
            "badge": "Analysis Wizard",
            "bullets": [
                ("Index Scoping:", "Select candidate indexes (e.g. endpoint_security, network_telemetry) to scope generation."),
                ("MITRE ATT&CK Matrix:", "Cross-references active inputs against existing coverage to detect unmonitored adversary tactics."),
                ("Deduplication Guard:", "Compares proposed detections against savedsearches.conf to prevent duplicate rules.")
            ],
            "output_label": "STAGE OUTPUT",
            "output_val": "Prioritized Detection Gaps"
        },
        {
            "num": "04",
            "kicker": "REFINEMENT",
            "title": "Review & Co-Pilot",
            "color": CYAN_LIGHT,
            "badge": "Workbench & Chat",
            "bullets": [
                ("Inspect Alert Cards:", "Review SPL query, cron schedule, earliest/latest times, suppression fields, and props stanzas."),
                ("Co-Pilot AI Dialog:", "Click 'Tailor Alert' or chat with Co-Pilot to refine query filters, thresholds, or ask guided questions."),
                ("Embedded Playbooks:", "Reviews default 4-stage SOC triage steps (Verify, Review, Scope, Contain) embedded in rule lookups.")
            ],
            "output_label": "STAGE OUTPUT",
            "output_val": "Tuned SPL + SOC Playbooks"
        },
        {
            "num": "05",
            "kicker": "DEPLOYMENT",
            "title": "Build & Package",
            "color": GREEN_ACCENT,
            "badge": "Build Modal",
            "bullets": [
                ("Select & Customize:", "Select vetted alert cards, specify custom App Name and target Splunk installation path."),
                ("Select Test Mode:", "Choose Live Simulator (.stash_hec + Run-Simulator.bat), Verification Guide (Markdown), or Alerts Only."),
                ("1-Click Deployment:", "Exports .zip & .spl archive with Deploy-To-Splunk.bat for silent CLI deployment to Splunk.")
            ],
            "output_label": "STAGE OUTPUT",
            "output_val": "Deployable App (.SPL / .ZIP)"
        }
    ]

    for idx, stg in enumerate(stages):
        stg_left = Inches(0.8) + idx * (step_w + step_gap)
        
        # Step Container Box
        box = slide2.shapes.add_shape(MSO_SHAPE.ROUNDED_RECTANGLE, stg_left, step_top, step_w, step_h)
        box.fill.solid()
        box.fill.fore_color.rgb = CARD_BG
        box.line.color.rgb = CARD_BORDER
        box.line.width = Pt(1)

        # Top Accent Strip
        bar = slide2.shapes.add_shape(MSO_SHAPE.RECTANGLE, stg_left, step_top, step_w, Inches(0.08))
        bar.fill.solid()
        bar.fill.fore_color.rgb = stg["color"]
        bar.line.fill.background()

        # Step Number Badge
        num_pill = slide2.shapes.add_shape(MSO_SHAPE.ROUNDED_RECTANGLE, stg_left + Inches(0.16), step_top + Inches(0.18), Inches(0.52), Inches(0.32))
        num_pill.fill.solid()
        num_pill.fill.fore_color.rgb = CARD_INNER
        num_pill.line.color.rgb = stg["color"]
        num_pill.line.width = Pt(1)
        tf_np = num_pill.text_frame
        p_np = tf_np.paragraphs[0]
        p_np.alignment = PP_ALIGN.CENTER
        p_np.text = stg["num"]
        p_np.font.name = FONT_HEADING
        p_np.font.size = Pt(11)
        p_np.font.bold = True
        p_np.font.color.rgb = stg["color"]

        # Stage Kicker & Title
        tb_head = slide2.shapes.add_textbox(stg_left + Inches(0.74), step_top + Inches(0.16), step_w - Inches(0.84), Inches(0.6))
        tf_h = tb_head.text_frame
        tf_h.word_wrap = True
        tf_h.margin_left = tf_h.margin_right = tf_h.margin_top = tf_h.margin_bottom = 0
        p_k = tf_h.paragraphs[0]
        p_k.text = stg["kicker"]
        p_k.font.name = FONT_HEADING
        p_k.font.size = Pt(8)
        p_k.font.bold = True
        p_k.font.color.rgb = stg["color"]
        p_t = tf_h.add_paragraph()
        p_t.text = stg["title"]
        p_t.font.name = FONT_HEADING
        p_t.font.size = Pt(11.5)
        p_t.font.bold = True
        p_t.font.color.rgb = TEXT_WHITE

        # Divider inside stage box
        div = slide2.shapes.add_shape(MSO_SHAPE.RECTANGLE, stg_left + Inches(0.16), step_top + Inches(0.82), step_w - Inches(0.32), Inches(0.01))
        div.fill.solid()
        div.fill.fore_color.rgb = INNER_BORDER
        div.line.fill.background()

        # Bullets
        tb_body = slide2.shapes.add_textbox(stg_left + Inches(0.16), step_top + Inches(0.92), step_w - Inches(0.32), step_h - Inches(1.85))
        tf_b = tb_body.text_frame
        tf_b.word_wrap = True
        tf_b.margin_left = tf_b.margin_right = tf_b.margin_top = tf_b.margin_bottom = 0

        for b_idx, (b_title, b_desc) in enumerate(stg["bullets"]):
            p = tf_b.paragraphs[0] if b_idx == 0 else tf_b.add_paragraph()
            run_t = p.add_run()
            run_t.text = b_title + " "
            run_t.font.bold = True
            run_t.font.size = Pt(9)
            run_t.font.color.rgb = TEXT_WHITE
            run_t.font.name = FONT_BODY

            run_d = p.add_run()
            run_d.text = b_desc
            run_d.font.bold = False
            run_d.font.size = Pt(8.5)
            run_d.font.color.rgb = TEXT_SLATE
            run_d.font.name = FONT_BODY
            p.space_after = Pt(6)

        # Output Artifact Box at the bottom of the card
        foot_box = slide2.shapes.add_shape(MSO_SHAPE.ROUNDED_RECTANGLE, stg_left + Inches(0.14), step_top + step_h - Inches(0.72), step_w - Inches(0.28), Inches(0.56))
        foot_box.fill.solid()
        foot_box.fill.fore_color.rgb = CARD_INNER
        foot_box.line.color.rgb = stg["color"]
        foot_box.line.width = Pt(1)
        tf_f = foot_box.text_frame
        tf_f.word_wrap = True
        tf_f.margin_left = tf_f.margin_right = Inches(0.08)
        tf_f.margin_top = Inches(0.05)
        tf_f.margin_bottom = Inches(0.04)
        p_f1 = tf_f.paragraphs[0]
        p_f1.text = stg["output_label"]
        p_f1.font.name = FONT_HEADING
        p_f1.font.size = Pt(7.5)
        p_f1.font.bold = True
        p_f1.font.color.rgb = stg["color"]
        p_f2 = tf_f.add_paragraph()
        p_f2.text = stg["output_val"]
        p_f2.font.name = FONT_BODY
        p_f2.font.size = Pt(8.5)
        p_f2.font.bold = True
        p_f2.font.color.rgb = TEXT_WHITE

        # Arrow connector between cards (for cards 0 to 3)
        if idx < 4:
            arrow_left = stg_left + step_w + Inches(0.04)
            arrow_tb = slide2.shapes.add_textbox(arrow_left, step_top + Inches(2.2), Inches(0.16), Inches(0.4))
            tf_a = arrow_tb.text_frame
            tf_a.margin_left = tf_a.margin_right = tf_a.margin_top = tf_a.margin_bottom = 0
            p_a = tf_a.paragraphs[0]
            p_a.alignment = PP_ALIGN.CENTER
            p_a.text = "→"
            p_a.font.name = FONT_HEADING
            p_a.font.size = Pt(16)
            p_a.font.bold = True
            p_a.font.color.rgb = CYAN_LIGHT

    # =========================================================================
    # SLIDE 3: Interface Walkthrough & Core System Architecture
    # =========================================================================
    slide3 = prs.slides.add_slide(blank_layout)
    set_slide_background(slide3)
    add_header(
        slide3,
        kicker_text="DEEP DIVE • INTERFACE & ARCHITECTURAL FOUNDATION",
        title_text="Lumen Deep Dive: Interface Walkthrough & Technical Engine",
        subtitle_text="Inside the 3-Pane Agentic Workspace, Air-Gapped Tool Harness, RAG Memory Bank, and Packaging Pipeline.",
        slide_num_str="SLIDE 03 / 03"
    )

    # Top Section: 3-Pane Workspace UI Breakdown
    top_w_left = Inches(0.8)
    top_w_total = Inches(11.733)
    top_h = Inches(2.55)

    ws_box = slide3.shapes.add_shape(MSO_SHAPE.ROUNDED_RECTANGLE, top_w_left, Inches(1.82), top_w_total, top_h)
    ws_box.fill.solid()
    ws_box.fill.fore_color.rgb = CARD_BG
    ws_box.line.color.rgb = CARD_BORDER
    ws_box.line.width = Pt(1)

    ws_bar = slide3.shapes.add_shape(MSO_SHAPE.RECTANGLE, top_w_left, Inches(1.82), top_w_total, Inches(0.06))
    ws_bar.fill.solid()
    ws_bar.fill.fore_color.rgb = CYAN_ACCENT
    ws_bar.line.fill.background()

    # Workspace Section Header
    tb_ws = slide3.shapes.add_textbox(top_w_left + Inches(0.2), Inches(1.92), Inches(4.5), Inches(0.32))
    tf_ws = tb_ws.text_frame
    tf_ws.word_wrap = True
    tf_ws.margin_left = tf_ws.margin_right = tf_ws.margin_top = tf_ws.margin_bottom = 0
    p = tf_ws.paragraphs[0]
    p.text = "THE 3-PANE AGENTIC IDE WORKSPACE"
    p.font.name = FONT_HEADING
    p.font.size = Pt(10.5)
    p.font.bold = True
    p.font.color.rgb = CYAN_LIGHT

    # Simulated Topbar Widgets
    tb_topbar = slide3.shapes.add_textbox(top_w_left + Inches(4.7), Inches(1.92), Inches(6.8), Inches(0.32))
    tf_tb = tb_topbar.text_frame
    tf_tb.word_wrap = True
    tf_tb.margin_left = tf_tb.margin_right = tf_tb.margin_top = tf_tb.margin_bottom = 0
    p = tf_tb.paragraphs[0]
    p.alignment = PP_ALIGN.RIGHT
    run = p.add_run()
    run.text = "[Primary SOC Workspace ▼]  [AI Usage: 1,420 Tok]  [Estimated Savings: $2,400]  [AI Debug ●]  [Build (4)]"
    run.font.name = FONT_CODE
    run.font.size = Pt(8.5)
    run.font.color.rgb = TEXT_MUTED

    # 3 Sub-Panes inside the workspace container
    pane_w = Inches(3.64)
    pane_gap = Inches(0.18)
    pane_top = Inches(2.28)
    pane_h = Inches(1.95)

    # Subpane 1: Pane 1 - Context Nodes
    p1_box = slide3.shapes.add_shape(MSO_SHAPE.ROUNDED_RECTANGLE, top_w_left + Inches(0.2), pane_top, pane_w, pane_h)
    p1_box.fill.solid()
    p1_box.fill.fore_color.rgb = CARD_INNER
    p1_box.line.color.rgb = INNER_BORDER
    p1_box.line.width = Pt(1)
    tf_p1 = p1_box.text_frame
    tf_p1.word_wrap = True
    tf_p1.margin_left = tf_p1.margin_right = Inches(0.14)
    tf_p1.margin_top = Inches(0.10)
    tf_p1.margin_bottom = Inches(0.08)
    p = tf_p1.paragraphs[0]
    p.text = "PANE 1: CONTEXT WINDOW"
    p.font.name = FONT_HEADING
    p.font.size = Pt(10)
    p.font.bold = True
    p.font.color.rgb = CYAN_LIGHT

    p1_items = [
        ("Live Ingestion Tree:", "Displays indexed .conf files, CSV lookups, ICDs, and sample raw logs in real time."),
        ("Specifics Checklist:", "Continuously evaluates coverage of mandatory files (indexes, inputs, props/transforms)."),
        ("Smart Node Inspector:", "Allows instant file viewing, syntax checks, and regex queries across all ingested nodes.")
    ]
    for b_title, b_desc in p1_items:
        p = tf_p1.add_paragraph()
        run_t = p.add_run()
        run_t.text = "• " + b_title + " "
        run_t.font.bold = True
        run_t.font.size = Pt(8.5)
        run_t.font.color.rgb = TEXT_WHITE
        run_d = p.add_run()
        run_d.text = b_desc
        run_d.font.size = Pt(8)
        run_d.font.color.rgb = TEXT_SLATE
        p.space_before = Pt(3)

    # Subpane 2: Pane 2 - Alerts Workbench
    p2_left = top_w_left + Inches(0.2) + pane_w + pane_gap
    p2_box = slide3.shapes.add_shape(MSO_SHAPE.ROUNDED_RECTANGLE, p2_left, pane_top, pane_w, pane_h)
    p2_box.fill.solid()
    p2_box.fill.fore_color.rgb = CARD_INNER
    p2_box.line.color.rgb = INNER_BORDER
    p2_box.line.width = Pt(1)
    tf_p2 = p2_box.text_frame
    tf_p2.word_wrap = True
    tf_p2.margin_left = tf_p2.margin_right = Inches(0.14)
    tf_p2.margin_top = Inches(0.10)
    tf_p2.margin_bottom = Inches(0.08)
    p = tf_p2.paragraphs[0]
    p.text = "PANE 2: ALERTS WORKBENCH"
    p.font.name = FONT_HEADING
    p.font.size = Pt(10)
    p.font.bold = True
    p.font.color.rgb = GREEN_LIGHT

    p2_items = [
        ("Detailed & Compact Views:", "Toggle between expansive detection cards and a high-density grid view."),
        ("Interactive Alert Cards:", "Inspect SPL query, MITRE technique tags, cron schedule, and suppression rules."),
        ("Built-In SOC Playbooks:", "Every card includes a 4-step triage workflow and quick-action 'Tailor Alert' triggers.")
    ]
    for b_title, b_desc in p2_items:
        p = tf_p2.add_paragraph()
        run_t = p.add_run()
        run_t.text = "• " + b_title + " "
        run_t.font.bold = True
        run_t.font.size = Pt(8.5)
        run_t.font.color.rgb = TEXT_WHITE
        run_d = p.add_run()
        run_d.text = b_desc
        run_d.font.size = Pt(8)
        run_d.font.color.rgb = TEXT_SLATE
        p.space_before = Pt(3)

    # Subpane 3: Pane 3 - Co-Pilot Chat
    p3_left = p2_left + pane_w + pane_gap
    p3_box = slide3.shapes.add_shape(MSO_SHAPE.ROUNDED_RECTANGLE, p3_left, pane_top, pane_w, pane_h)
    p3_box.fill.solid()
    p3_box.fill.fore_color.rgb = CARD_INNER
    p3_box.line.color.rgb = INNER_BORDER
    p3_box.line.width = Pt(1)
    tf_p3 = p3_box.text_frame
    tf_p3.word_wrap = True
    tf_p3.margin_left = tf_p3.margin_right = Inches(0.14)
    tf_p3.margin_top = Inches(0.10)
    tf_p3.margin_bottom = Inches(0.08)
    p = tf_p3.paragraphs[0]
    p.text = "PANE 3: CO-PILOT CHAT"
    p.font.name = FONT_HEADING
    p.font.size = Pt(10)
    p.font.bold = True
    p.font.color.rgb = PURPLE_LIGHT

    p3_items = [
        ("Conversational Engineering:", "Instruct agent in plain English to craft new detections or optimize existing SPL."),
        ("Guided SOC Clarification:", "Generates 2-5 clickable choices when telemetry fields are missing rather than guessing."),
        ("Live Card Upserting:", "Agent updates Alert Cards directly in the Workbench with full audit traceability.")
    ]
    for b_title, b_desc in p3_items:
        p = tf_p3.add_paragraph()
        run_t = p.add_run()
        run_t.text = "• " + b_title + " "
        run_t.font.bold = True
        run_t.font.size = Pt(8.5)
        run_t.font.color.rgb = TEXT_WHITE
        run_d = p.add_run()
        run_d.text = b_desc
        run_d.font.size = Pt(8)
        run_d.font.color.rgb = TEXT_SLATE
        p.space_before = Pt(3)

    # Bottom Section: 4 Core Architectural Subsystems
    bot_top = Inches(4.55)
    bot_card_w = Inches(2.78)
    bot_gap = Inches(0.20)
    bot_h = Inches(2.60)

    subsystems = [
        {
            "kicker": "AIR-GAPPED AGENT HARNESS",
            "title": "Strict 5-Tool Guardrail",
            "color": AMBER_ACCENT,
            "badge": "Security Sandbox",
            "bullets": [
                ("list_context_nodes:", "Enumerates ingested configs and local artifacts."),
                ("read_context_file:", "Paginates lines from ingested config stanzas."),
                ("search_context_regex:", "Scans local context for patterns and IOCs."),
                ("upsert_alert_card:", "Commits structured detections to workbench."),
                ("request_clarification:", "Prompts user when field evidence is missing.")
            ]
        },
        {
            "kicker": "RETRIEVAL ENGINE",
            "title": "Context Memory & RAG",
            "color": CYAN_ACCENT,
            "badge": "In-Memory Knowledge",
            "bullets": [
                ("Deterministic Parser:", "Extracts stanzas from .conf and CSV headers."),
                ("BM25 / Keyword Retrieval:", "Ranks and supplies only relevant excerpts to agent."),
                ("Telemetry Scoping:", "Maps sourcetypes and inputs to active indexes."),
                ("Signature Cache:", "Auto-refreshes state only when files change."),
                ("Multi-Workspace Isolation:", "Keeps customer projects strictly separated.")
            ]
        },
        {
            "kicker": "OBSERVABILITY & AUDIT",
            "title": "Live AI Debug & Costs",
            "color": GREEN_ACCENT,
            "badge": "Full Transparency",
            "bullets": [
                ("Token Telemetry:", "Tracks prompt/completion tokens and exact cost."),
                ("Financial ROI Engine:", "Calculates labor savings ($400/alert, $200/playbook)."),
                ("Audit Trace Drawer:", "Displays raw API payloads, retries, and errors."),
                ("Reasoning Summaries:", "Auditable decision logs without exposed chain-of-thought."),
                ("Zero Telemetry Exfiltration:", "Logs and tokens stay inside local boundaries.")
            ]
        },
        {
            "kicker": "PACKAGING & VERIFICATION",
            "title": "Build & Simulation Engine",
            "color": PURPLE_ACCENT,
            "badge": "Production Export",
            "bullets": [
                ("Splunk App Bundler:", "Generates app.conf, savedsearches, props, lookups."),
                (".SPL & .ZIP Archives:", "Exports dual formats for Splunk Web or CLI."),
                ("Synthetic Event Injector:", "Creates .stash_hec test events for safe testing."),
                ("Deploy-To-Splunk.bat:", "Silent 1-click installer into $SPLUNK_HOME."),
                ("Verification Guide:", "Includes standalone | makeresults test queries.")
            ]
        }
    ]

    for idx, sub in enumerate(subsystems):
        sub_left = Inches(0.8) + idx * (bot_card_w + bot_gap)

        s_box = slide3.shapes.add_shape(MSO_SHAPE.ROUNDED_RECTANGLE, sub_left, bot_top, bot_card_w, bot_h)
        s_box.fill.solid()
        s_box.fill.fore_color.rgb = CARD_BG
        s_box.line.color.rgb = CARD_BORDER
        s_box.line.width = Pt(1)

        s_bar = slide3.shapes.add_shape(MSO_SHAPE.RECTANGLE, sub_left, bot_top, bot_card_w, Inches(0.06))
        s_bar.fill.solid()
        s_bar.fill.fore_color.rgb = sub["color"]
        s_bar.line.fill.background()

        tb_sub = slide3.shapes.add_textbox(sub_left + Inches(0.14), bot_top + Inches(0.12), bot_card_w - Inches(0.28), bot_h - Inches(0.2))
        tf_s = tb_sub.text_frame
        tf_s.word_wrap = True
        tf_s.margin_left = tf_s.margin_right = tf_s.margin_top = tf_s.margin_bottom = 0

        p = tf_s.paragraphs[0]
        p.text = sub["kicker"]
        p.font.name = FONT_HEADING
        p.font.size = Pt(7.5)
        p.font.bold = True
        p.font.color.rgb = sub["color"]

        p = tf_s.add_paragraph()
        p.text = sub["title"]
        p.font.name = FONT_HEADING
        p.font.size = Pt(11)
        p.font.bold = True
        p.font.color.rgb = TEXT_WHITE
        p.space_after = Pt(4)

        for b_idx, (b_title, b_desc) in enumerate(sub["bullets"]):
            p = tf_s.add_paragraph()
            run_t = p.add_run()
            run_t.text = "• " + b_title + " "
            run_t.font.bold = True
            run_t.font.size = Pt(8)
            run_t.font.color.rgb = TEXT_WHITE
            run_t.font.name = FONT_BODY

            run_d = p.add_run()
            run_d.text = b_desc
            run_d.font.bold = False
            run_d.font.size = Pt(7.8)
            run_d.font.color.rgb = TEXT_SLATE
            run_d.font.name = FONT_BODY
            p.space_after = Pt(2.5)

    # Save presentation
    prs.save(output_path)
    print(f"Enhanced presentation successfully saved to: {output_path}")

if __name__ == "__main__":
    out_file = r"C:\Users\e490964\Downloads\Devin\lumen-main\Lumen_Tool_Overview.pptx"
    create_deck(out_file)
