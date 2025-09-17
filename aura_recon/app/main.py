
from flask import render_template, request, make_response, jsonify
from app import app
from app.utils.nmap_scanner import run_nmap_scan
from app.utils.nikto_scanner import run_nikto_scan
from app.utils.nvd_search import download_and_unzip_nvd_data, search_nvd_by_product
from fpdf import FPDF
import ollama
import csv
from io import StringIO

def generate_pdf_report(target, nmap_results, nikto_results):
    pdf = FPDF()
    pdf.add_page()
    pdf.set_font("Arial", "B", 16)
    pdf.cell(200, 10, txt=f"IVS Recon Report for {target}", ln=True, align='C')

    pdf.set_font("Arial", "B", 12)
    pdf.cell(200, 10, txt="Nmap Scan Results", ln=True, align='L')
    pdf.set_font("Arial", size=10)
    if isinstance(nmap_results, dict) and 'error' in nmap_results:
        pdf.multi_cell(0, 10, txt=nmap_results['error'])
    elif nmap_results:
        pdf.multi_cell(0, 10, txt=nmap_results)
    else:
        pdf.multi_cell(0, 10, txt="No Nmap results.")

    pdf.ln(10)

    pdf.set_font("Arial", "B", 12)
    pdf.cell(200, 10, txt="Nikto Scan Results", ln=True, align='L')
    pdf.set_font("Arial", size=10)
    if isinstance(nikto_results, dict) and 'error' in nikto_results:
        pdf.multi_cell(0, 10, txt=nikto_results['error'])
    elif nikto_results:
        pdf.multi_cell(0, 10, txt=nikto_results)
    else:
        pdf.multi_cell(0, 10, txt="No Nikto results.")

    response = make_response(pdf.output(dest='S'))
    response.headers.set('Content-Disposition', 'attachment', filename=f'IVS_Recon_Report_{target}.pdf')
    response.headers.set('Content-Type', 'application/pdf')
    return response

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
