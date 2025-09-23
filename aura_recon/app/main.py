from flask import render_template, request, make_response, jsonify, redirect, url_for
import threading
from app import app
from app.utils.nmap_scanner import run_nmap_scan
from app.utils.nikto_scanner import run_nikto_scan
from app.utils.nvd_search import download_and_unzip_nvd_data, search_nvd_by_product
from fpdf import FPDF
import ollama
import csv
from io import StringIO
from app.database import add_scan, update_scan, get_scans, get_scan_by_id

def create_pdf_table(pdf, header, data):
    with pdf.table() as table:
        # Add header
        header_row = table.row()
        for h in header:
            header_row.cell(h)

        # Add data rows
        for data_row in data:
            row = table.row()
            for item in data_row:
                row.cell(item)

def get_ai_analysis(scan_results):
    prompt = f"""Analyze the following scan results and provide a summary of vulnerabilities, potential CVEs, and recommended prevention measures.

{scan_results}

Provide the output in a structured format."""
    try:
        response = ollama.chat(
            model='mistral',
            messages=[{'role': 'user', 'content': prompt}]
        )
        return response['message']['content']
    except Exception as e:
        return f"Error getting AI analysis: {e}"

def generate_pdf_report(target, nmap_results, nikto_results, ai_analysis=""):
    try:
        pdf = FPDF(orientation='L') # Landscape orientation
        pdf.add_page()
        pdf.set_font("Arial", "B", 16)
        pdf.cell(0, 10, txt=f"IVS Recon Report for {target}", ln=True, align='C')

        # Nmap results
        pdf.ln(10)
        pdf.set_font("Arial", "B", 12)
        pdf.cell(0, 10, txt="Nmap Scan Results", ln=True, align='L')
        pdf.set_font("Arial", size=10)
        if isinstance(nmap_results, dict) and 'error' in nmap_results:
            pdf.multi_cell(0, 10, txt=str(nmap_results['error']))
        elif nmap_results:
            lines = nmap_results.strip().split('\n')
            if len(lines) > 1:
                try:
                    reader = csv.reader(lines[1:], delimiter=';')
                    header = next(reader)
                    data = list(reader)
                    create_pdf_table(pdf, header, data)
                except StopIteration:
                    pdf.multi_cell(0, 10, txt="No Nmap results.")
            else:
                pdf.multi_cell(0, 10, txt="No Nmap results.")
        else:
            pdf.multi_cell(0, 10, txt="No Nmap results.")

        # Nikto results
        pdf.ln(10)
        pdf.set_font("Arial", "B", 12)
        pdf.cell(0, 10, txt="Nikto Scan Results", ln=True, align='L')
        pdf.set_font("Arial", size=10)
        if isinstance(nikto_results, dict) and 'error' in nikto_results:
            pdf.multi_cell(0, 10, txt=str(nikto_results['error']))
        elif nikto_results:
            try:
                reader = csv.reader(StringIO(nikto_results))
                header = ["Hostname", "IP", "Port", "Banner", "Vulnerabilities"]
                data = list(reader)
                create_pdf_table(pdf, header, data)
            except Exception as e:
                pdf.multi_cell(0, 10, txt=f"Error parsing Nikto results: {e}")
        else:
            pdf.multi_cell(0, 10, txt="No Nikto results.")

        # AI Analysis
        if ai_analysis:
            pdf.ln(10)
            pdf.set_font("Arial", "B", 12)
            pdf.cell(0, 10, txt="AI Analysis", ln=True, align='L')
            pdf.set_font("Arial", size=10)
            pdf.multi_cell(0, 10, txt=ai_analysis)

        response = make_response(bytes(pdf.output()))
        response.headers.set('Content-Disposition', 'inline', filename=f'IVS_Recon_Report_{target}.pdf')
        response.headers.set('Content-Type', 'application/pdf')
        return response
    except Exception as e:
        return f"Error generating PDF: {e}"

def run_scan_in_background(target, scan_id, app_context):
    with app_context:
        nmap_results = run_nmap_scan(target)
        nikto_results = run_nikto_scan(target)

        combined_results = f"Nmap Results:\n{nmap_results}\n\nNikto Results:\n{nikto_results}"
        ai_analysis = get_ai_analysis(combined_results)

        update_scan(scan_id, nmap_results, nikto_results, ai_analysis)

@app.route('/')
def index():
    return render_template('index.html')

@app.route('/history')
def history():
    scans = get_scans()
    return render_template('history.html', scans=scans)

@app.route('/scan', methods=['POST'])
def scan():
    target = request.form['target']
    
    scan_id = add_scan(target)

    app_context = app.app_context()
    scan_thread = threading.Thread(target=run_scan_in_background, args=(target, scan_id, app_context))
    scan_thread.start()

    return redirect(url_for('history'))

@app.route('/download/<int:scan_id>')
def download_report(scan_id):
    scan = get_scan_by_id(scan_id)
    # scan columns: id(0), target(1), nmap_data(2), nikto_data(3), ai_analysis(4), status(5), timestamp(6)
    if scan and scan[5] == 'completed':
        return generate_pdf_report(scan[1], scan[2], scan[3], scan[4])
    return "Scan not found or still in progress", 404

@app.route('/chat', methods=['POST'])
def chat():
    message = request.json['message']
    response = ollama.chat(
        model='mistral',
        messages=[{'role': 'user', 'content': message}]
    )
    return jsonify(response['message']['content'])

@app.route('/search_nvd', methods=['POST'])
def search_nvd():
    product = request.json['product']
    version = request.json['version']
    nvd_data = download_and_unzip_nvd_data('2024') # Using 2024 data for now
    results = search_nvd_by_product(product, version, nvd_data)
    return jsonify(results)
