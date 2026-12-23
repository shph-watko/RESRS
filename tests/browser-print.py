from pathlib import Path
import json
import base64
from playwright.sync_api import sync_playwright

html = Path(__file__).with_name('dashboard-page.html').read_text()
html = html.replace('<head>', '<head><base href="https://resrs.mywebapp.website/">', 1)
report_id = '6fc05a44-5b8e-414d-a5da-480fff7dbbb7'
report = {
    'id': report_id,
    'reportNo': 'RESRA-20261222-ABC123',
    'status': 'reviewing',
    'payload': {
        'companyType':'main','companyName':'Test Company','projectName':'Test Project','location':'Zone A','department':'Safety',
        'incidentDate':'2026-12-22','incidentTime':'10:30','classification':['nearmiss'],
        'injury':{},'property':{},'nearmiss':{'description':'A sample near miss event with a clear narrative.','estimatedCost':'10000'},
        'description':'Worker noticed a loose handrail at the stair landing and stopped access to the area.','immediateCorrectiveAction':'Area isolated and supervisor informed.',
        'reportedBy':'QA Tester','reportedDate':'2026-12-22','supervisor':'Site Supervisor','supervisorDate':'2026-12-22',
        'investigationRequired':'necessary','basicCauses':['Failure to follow rules or established procedures'],'otherCause':''
    },
    'staff': {
        'correctiveActions':[{'action':'Repair and secure the handrail','responsible':'Maintenance','targetDate':'2026-12-24','completionDate':'2026-12-23'}],
        'investigationTeam':['QA Tester','Safety Manager','',''],'investigationDate':'2026-12-22','investigationTime':'11:00','managerRecommendation':'Conduct weekly checks.'
    },
    'attachments':[
        {'id':'00000000-0000-4000-8000-000000000001','filename':'evidence-1.png'},
        {'id':'00000000-0000-4000-8000-000000000002','filename':'evidence-2.png'},
        {'id':'00000000-0000-4000-8000-000000000003','filename':'evidence-3.png'}
    ], 'createdAt':'2026-12-22T10:35:00.000Z','updatedAt':'2026-12-22T12:00:00.000Z'
}
with sync_playwright() as p:
    browser = p.chromium.launch(executable_path='/usr/bin/chromium', headless=True, args=['--no-sandbox'])
    context = browser.new_context(accept_downloads=True)
    page = context.new_page()
    context.route('https://cdnjs.cloudflare.com/**', lambda route: route.abort())
    context.route('https://cdn.jsdelivr.net/**', lambda route: route.abort())
    def handle(route):
        url=route.request.url
        if '/api/admin/reports?' in url:
            route.fulfill(status=200, content_type='application/json', body=json.dumps({'reports':[{
                'id':report_id,'reportNo':report['reportNo'],'status':report['status'],'payload':report['payload'],'createdAt':report['createdAt'],'updatedAt':report['updatedAt']
            }], 'total':1, 'summary':{'total':1,'new':0,'reviewing':1,'closed':0}}))
        elif f'/api/admin/reports/{report_id}' in url:
            route.fulfill(status=200, content_type='application/json', body=json.dumps({'report':report}))
        elif '/api/admin/photos/' in url:
            pixel = base64.b64decode('iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+/u9sAAAAASUVORK5CYII=')
            route.fulfill(status=200, content_type='image/png', body=pixel)
        else:
            route.fulfill(status=404, content_type='application/json', body='{}')
    context.route('https://resrs.mywebapp.website/api/**', handle)
    page.set_content(html, wait_until='domcontentloaded')
    page.wait_for_selector('#reportRows tr[data-id]')
    page.locator(f'#reportRows tr[data-id="{report_id}"]').click()
    page.wait_for_selector('#detailBackdrop.open')
    with page.expect_popup() as popup_info:
        page.locator('#printBtn').click()
    popup=popup_info.value
    popup.wait_for_load_state('load')
    popup.wait_for_selector('.sheet')
    pages=popup.locator('.sheet').count()
    assert pages == 2, f'Expected 2 print pages for three sample photos, got {pages}'
    popup.wait_for_function("Array.from(document.images).every(img => img.complete && img.naturalWidth > 0)")
    assert popup.locator('.sheet').nth(0).locator('.photo img').count() == 0, 'Photos must not appear on page 1'
    assert popup.locator('.sheet').nth(1).locator('.photo img').count() == 3, 'All three attached photos must appear on page 2'
    assert popup.locator('.sheet').nth(1).locator('figcaption').count() == 3, 'Each photo must have a caption'
    pdf_path=str(Path(__file__).with_name('print-preview.pdf'))
    popup.pdf(path=pdf_path, format='Letter', print_background=True, prefer_css_page_size=True)
    print(json.dumps({'ok':True,'print_pages':pages,'pdf':pdf_path,'page_1_text':popup.locator('.sheet').nth(0).inner_text()[:180], 'page_2_text':popup.locator('.sheet').nth(1).inner_text()[:180], 'page_2_photos':popup.locator('.sheet').nth(1).locator('.photo').count()},ensure_ascii=False,indent=2))
    browser.close()
