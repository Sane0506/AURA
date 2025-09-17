
import requests
import json

NVD_BASE_URL = "https://nvd.nist.gov/feeds/json/cve/1.1/nvdcve-1.1-{year}.json.zip"


def download_and_unzip_nvd_data(year):
    """
    Downloads and unzips the NVD data for the given year.
    """
    url = NVD_BASE_URL.format(year=year)
    response = requests.get(url, stream=True)
    response.raise_for_status() # Raise an exception for bad status codes

    import zipfile
    import io

    with zipfile.ZipFile(io.BytesIO(response.content)) as z:
        # The zip file should contain a single JSON file
        json_file_name = z.namelist()[0]
        with z.open(json_file_name) as f:
            return json.load(f)



def get_cve_details(cve_item):
    """
    Extracts relevant details from a single CVE item.
    """
    cve_id = cve_item["cve"]["CVE_data_meta"]["ID"]
    description = cve_item["cve"]["description"]["description_data"][0]["value"]
    base_score = None
    if "baseMetricV3" in cve_item["impact"]:
        base_score = cve_item["impact"]["baseMetricV3"]["cvssV3"]["baseScore"]
    elif "baseMetricV2" in cve_item["impact"]:
        base_score = cve_item["impact"]["baseMetricV2"]["cvssV2"]["baseScore"]

    return {
        "cve_id": cve_id,
        "description": description,
        "base_score": base_score
    }


def search_nvd_by_product(product, version, nvd_data):
    """
    Searches the NVD data for vulnerabilities related to a specific product and version.
    """
    results = []
    for item in nvd_data["CVE_Items"]:
        # This is a very basic search and can be improved.
        # We are checking if the product and version are mentioned in the description.
        description = item["cve"]["description"]["description_data"][0]["value"]
        if product.lower() in description.lower() and version.lower() in description.lower():
            results.append(get_cve_details(item))

    return results
