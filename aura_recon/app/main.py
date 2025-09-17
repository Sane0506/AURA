from flask import render_template, request, make_response, jsonify
from app import app
from app.utils.nmap_scanner import run_nmap_scan
from app.utils.nikto_scanner import run_nikto_scan
from app.utils.nvd_search import download_and_unzip_nvd_data, search_nvd_by_product
from fpdf import FPDF
import ollama
import csv
from io import StringIO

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

def generate_pdf_report(target, nmap_results, nikto_results):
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

        response = make_response(bytes(pdf.output()))
        response.headers.set('Content-Disposition', 'inline', filename=f'IVS_Recon_Report_{target}.pdf')
        response.headers.set('Content-Type', 'application/pdf')
        return response
    except Exception as e:
        return f"Error generating PDF: {e}"

@app.route('/')
def index():
    return render_template('index.html')

@app.route('/scan', methods=['POST'])
def scan():
    target = request.form['target']
    nmap_results = run_nmap_scan(target)
    nikto_results = run_nikto_scan(target)

    return generate_pdf_report(target, nmap_results, nikto_results)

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
