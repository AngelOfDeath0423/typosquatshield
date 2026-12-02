"""TyposquatShield dashboard: read-only risk advisory client."""
import base64
import math
import os
import re
from pathlib import Path

import httpx
import streamlit as st
from streamlit.errors import StreamlitSecretNotFoundError

LOGO = Path(__file__).parent / 'assets' / 'logo.png'
API = os.getenv('TPS_API_URL')
if not API:
    try:
        API = st.secrets.get('TPS_API_URL')
    except (StreamlitSecretNotFoundError, FileNotFoundError):
        pass
API = (API or 'http://127.0.0.1:8000').rstrip('/')
RISK = {'Low Risk': 'success', 'Caution': 'warning', 'High Risk': 'error', 'Not Applicable': 'info', 'Not Assessed': 'info'}
STATUS = {'experimental_ml_completed': 'ML-assisted assessment', 'exact_reference_match_ml_not_applicable': 'Curated reference assessment', 'similarity_only': 'Name and availability assessment', 'standard_library': 'Python standard library'}
STATIC = {'complete': 'Completed', 'partial': 'Partially completed', 'failed': 'Unsuccessful', 'not_scanned': 'Not scanned'}
FEATURES = {'static_network_imports': 'Network-related imports', 'static_process_imports': 'Process-related imports', 'static_file_imports': 'File-related imports', 'static_network_calls': 'Network-related calls', 'static_process_calls': 'Process-related calls', 'static_file_calls': 'File-related calls', 'static_decode_calls': 'Decoding operations', 'static_long_encoded_strings': 'Long encoded strings', 'static_parse_errors': 'Python parsing errors'}
NAME = re.compile(r'[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?')

st.set_page_config(page_title='TyposquatShield | Package Assessment', page_icon=str(LOGO) if LOGO.is_file() else '🛡️', layout='wide')
st.markdown('''<style>
.block-container {max-width:1100px;padding-top:2.5rem;padding-bottom:3rem;}
h1,h2,h3 {letter-spacing:-.025em;overflow-wrap:anywhere;}
[data-testid="stMetric"], [data-testid="stForm"] {
    background:var(--secondary-background-color, transparent);
    border:1px solid currentColor;
    border-color:color-mix(in srgb, currentColor 18%, transparent);
    border-radius:12px;padding:16px;min-width:0;box-sizing:border-box;
}
[data-testid="stForm"] {border-radius:14px;padding:20px;}
[data-testid="stMetricValue"] {font-size:1.55rem;white-space:normal;overflow-wrap:anywhere;}
[data-testid="stMetricValue"] > div, [data-testid="stMetricLabel"] p {
    white-space:normal !important;overflow-wrap:anywhere;overflow:visible;text-overflow:clip;
}
[data-testid="stText"], [data-testid="stText"] pre, [data-testid="stText"] div {
    white-space:pre-wrap !important;overflow-wrap:anywhere;
}
[data-testid="stRadio"] [role="radiogroup"] {flex-wrap:wrap;row-gap:.5rem;}
[data-testid="stDataFrame"] {max-width:100%;min-width:0;}
 .tps-brand {display:flex;align-items:center;gap:1.5rem;min-width:0;margin:0 0 1rem;overflow:visible;}
.tps-brand-logo {display:block;width:76px;height:76px;object-fit:contain;flex:0 0 76px;}
.tps-brand-copy {min-width:0;flex:1;}
.tps-brand h1 {margin:0;padding:0;font-size:2.5rem;line-height:1.2;color:inherit;}
.tps-brand .tps-brand-subtitle {margin:0.85rem 0 0 !important;font-size:12px !important;line-height:1.45 !important;color:inherit !important;opacity:.68;overflow-wrap:anywhere;}
@media (max-width:640px) {
    .tps-brand {gap:.65rem;margin-bottom:.75rem;}
    .tps-brand-logo {width:68px;height:68px;flex-basis:68px;}
    .tps-brand h1 {font-size:clamp(1.15rem,5.6vw,1.9rem) !important;line-height:1.2;overflow-wrap:normal;}
    .tps-brand .tps-brand-subtitle {font-size:10px !important;margin-top:.65rem !important;line-height:1.5 !important;}
    .block-container {padding:4rem 1rem 2rem;max-width:100%;box-sizing:border-box;}
    h1 {font-size:clamp(1.65rem,7vw,2.2rem) !important;}
    h2 {font-size:1.5rem !important;}
    h3 {font-size:1.2rem !important;}
    [data-testid="stHorizontalBlock"] {flex-direction:column !important;gap:.75rem;}
    [data-testid="stHorizontalBlock"] > [data-testid="stColumn"],
    [data-testid="stHorizontalBlock"] > [data-testid="column"] {
        width:100% !important;flex:1 1 auto !important;min-width:0 !important;
    }
    [data-testid="stMetric"], [data-testid="stForm"] {padding:12px;}
    [data-testid="stMetricValue"] {font-size:1.35rem;}
    [data-testid="stRadio"] [role="radiogroup"] {flex-direction:column;align-items:flex-start;}
    [data-testid="stButton"] button, [data-testid="stFormSubmitButton"] button {min-height:44px;width:100%;}
    [data-testid="stTextInput"] input {font-size:16px;}
}
</style>''', unsafe_allow_html=True)


def obj(v):
    return v if isinstance(v, dict) else {}


def seq(v):
    return v if isinstance(v, list) else []


def plain(v):
    return ''.join(c if c.isprintable() else ' ' for c in str(v)) if v is not None else 'Unavailable'


def number(v):
    if isinstance(v, (int, float)) and not isinstance(v, bool) and math.isfinite(v) and v >= 0:
        return v
    return None


def canonical(v):
    return re.sub(r'[-_.]+', '-', v).lower()


def validate(r, name=None, force_pypi=False):
    if not isinstance(r, dict):
        raise ValueError('Expected assessment object')
    p, risk, context = r.get('package'), r.get('risk_level'), r.get('assessment_context')
    if not isinstance(p, str) or not p.strip() or (name and canonical(p) != canonical(name)):
        raise ValueError('Invalid package identity')
    if not isinstance(risk, str) or risk not in RISK:
        raise ValueError('Invalid advisory')
    if context not in ('pypi', 'stdlib', None) or (force_pypi and context == 'stdlib'):
        raise ValueError('Invalid context')
    if context == 'stdlib' and risk != 'Not Applicable' or context == 'pypi' and risk == 'Not Applicable':
        raise ValueError('Inconsistent advisory')
    if r.get('advisory_policy_version') == '0.4.0':
        availability = r.get('metadata_status')
        if availability == 'not_found' and risk != 'Not Assessed':
            raise ValueError('Inconsistent unavailable package advisory')
        if availability == 'available' and risk == 'Not Assessed':
            raise ValueError('Inconsistent available package advisory')
    for key in ('metadata', 'ml_prediction', 'static_analysis', 'typosquatting', 'reputation', 'standard_library'):
        if r.get(key) is not None and not isinstance(r[key], dict):
            raise ValueError('Invalid assessment field')
    return r


def request(method, path, **kwargs):
    with httpx.Client(timeout=120.0 if method == 'POST' else 15.0) as client:
        response = client.request(method, API + path, **kwargs)
        response.raise_for_status()
        return response.json()


def error_message(exc):
    if isinstance(exc, httpx.TimeoutException):
        return 'The service took too long to respond. Please try again.'
    if isinstance(exc, httpx.HTTPStatusError):
        return f'The service returned HTTP {exc.response.status_code}. Please check your request or try again.'
    if isinstance(exc, (httpx.RequestError, httpx.InvalidURL)):
        return 'The assessment service is unavailable. Please try again later.'
    return 'The service returned an invalid response.'


def reasons(r):
    items = seq(r.get('advisory_reasons')) or seq(r.get('reasons'))
    if not items:
        st.info('No explanation was returned.')
    for i, item in enumerate(items, 1):
        st.text(f'{i}. {plain(item)}')


def show_ml(r):
    ml = obj(r.get('ml_prediction'))
    if not ml:
        st.info('No ML prediction was produced for this assessment.')
        return
    a, b, c = st.columns(3)
    a.metric('Model', 'V4 Ensemble' if ml.get('model_version') == 'V4' else plain(ml.get('model_version')))
    score = number(ml.get('openssf_association_score'))
    b.metric('Association score', f'{score:.4f}' if score is not None and score <= 1 else 'Unavailable')
    c.metric('Input features', plain(ml.get('input_feature_count')))
    groups = {'openssf_exact_version_candidate': 'OpenSSF-associated candidate group', 'presumed_legitimate': 'Presumed legitimate candidate group'}
    group = plain(ml.get('predicted_candidate_group'))
    st.text('Candidate group: ' + groups.get(group, group))
    st.caption('Association with provisional training labels, not a verified probability of malware. The final advisory also considers other evidence.')
    with st.expander('Technical model information'):
        st.json(ml, expanded=False)


def show_static(r):
    s = obj(r.get('static_analysis'))
    status = plain(s.get('scan_status'))
    if status == 'complete':
        st.success('Source inspection completed.')
    elif status == 'not_scanned':
        st.info('No source inspection was performed.')
    else:
        st.warning('Source inspection is unavailable or incomplete. This does not establish safety.')
    a, b = st.columns(2)
    a.metric('Scan status', STATIC.get(status, status))
    b.metric('Python files inspected', plain(s.get('processed_python_files')))
    if s.get('artifact_filename'):
        st.text('Inspected artifact: ' + plain(s['artifact_filename']))
    features = obj(s.get('features'))
    rows = [{'Indicator': label, 'Count': number(features[key])} for key, label in FEATURES.items() if key in features and number(features[key]) is not None]
    if rows:
        st.dataframe(rows, hide_index=True, width='stretch')
    for item in seq(s.get('limitations')):
        st.text('• ' + plain(item))
    st.caption('Only the selected artifact is inspected. Indicators are not proof of maliciousness; package code is not executed by the scanner.')


def display(r):
    st.divider()
    st.subheader('Assessment result')
    a, b, c = st.columns(3)
    a.metric('Package', plain(r.get('package')))
    availability = r.get('metadata_status')
    labels = {'available': 'Available', 'not_found': 'Not Found', 'not_applicable': 'Not Applicable'}
    b.metric('Package availability', labels.get(availability, 'Unknown'))
    c.metric('Risk advisory', r['risk_level'])
    if r.get('version') is not None:
        st.text('Version: ' + plain(r['version']))
    risk = r['risk_level']
    messages = {'Low Risk': 'Low Risk — reassuring indicators, but safety is not guaranteed.', 'Caution': 'Caution — additional verification is recommended.', 'High Risk': 'High Risk — verify the package identity and evidence before installation.', 'Not Applicable': 'Not Applicable — standard-library recognition is not a package safety scan.', 'Not Assessed': 'Not Assessed — insufficient package evidence for risk classification.'}
    getattr(st, RISK[risk])(messages[risk])
    if availability == 'not_found':
        st.warning('Package not found on PyPI. Verify the intended package name before installation.')
        if risk != 'Not Assessed':
            st.caption('This historical result retains its original advisory policy.')
    status = plain(r.get('assessment_status'))
    st.text('Assessment: ' + STATUS.get(status, status))
    if r.get('advisory_policy_version'):
        st.caption('Advisory policy: ' + plain(r['advisory_policy_version']))
    if r.get('assessment_context') == 'stdlib':
        st.subheader('Why installation is normally unnecessary')
        reasons(r)
        st.info('Choose PyPI distribution to assess a separately published package with this name.')
        return
    if obj(r.get('standard_library')).get('is_standard_library'):
        st.info('This result concerns the separately published PyPI distribution, not the Python standard-library module.')
    rep = obj(r.get('reputation'))
    age = number(rep.get('observed_package_age_days'))
    count = number(rep.get('prior_release_count'))
    if age is not None or count is not None:
        a, b = st.columns(2)
        a.metric('Observed release history', f'{age / 365.25:.1f} years' if age is not None else 'Unavailable')
        b.metric('Observed prior releases', str(count) if count is not None else 'Unavailable')
    st.subheader('Understanding your result')
    reasons(r)
    suggestions = []
    pattern_details = []
    for item in seq(obj(r.get('typosquatting')).get('suggestions')):
        if not isinstance(item, dict):
            continue
        sim = number(item.get('similarity'))
        pattern = item.get('pattern_type')
        suggestions.append({'Suggested package': plain(item.get('reference_package')), 'Edit distance': plain(item.get('edit_distance')), 'Name similarity': f'{sim * 100:.1f}%' if sim is not None and sim <= 1 else 'Unavailable', 'Potential pattern': plain(pattern) if pattern else 'Not recorded'})
        if isinstance(pattern, str) and pattern:
            pattern_details.append((plain(item.get('reference_package')), plain(pattern), item.get('pattern_explanation')))
    if suggestions:
        st.subheader('Potential typosquatting patterns' if pattern_details else 'Check the intended package name')
        st.dataframe(suggestions, hide_index=True, width='stretch')
        for reference, pattern, explanation in pattern_details:
            with st.container(border=True):
                st.text(f'{pattern} — {reference}')
                if isinstance(explanation, str) and explanation:
                    st.text(plain(explanation))
        st.caption('Similarity alone does not establish maliciousness or trustworthiness.')
    st.subheader('Supporting evidence')
    show_ml(r)
    with st.expander('Static source inspection', expanded=obj(r.get('static_analysis')).get('scan_status') == 'complete'):
        show_static(r)
    with st.expander('Package information'):
        m = obj(r.get('metadata'))
        for label, key in [('Name','package_name'), ('Version','version'), ('Summary','summary'), ('Python requirement','requires_python'), ('License','license'), ('Release count','release_count')]:
            if m.get(key) not in (None, '', [], {}):
                st.text(label + ': ' + plain(m[key]))
        st.caption('PyPI metadata may be incomplete or self-reported.')
    st.caption('Advisory only. No guarantee of package safety or malware verification.')


def assessment_page():
    st.header('Assess before you install')
    st.caption('Review package identity, reputation and potential risk indicators.')
    with st.form('assessment_form'):
        name = st.text_input('Package name', placeholder='e.g. requests, humanize, reqeusts', max_chars=214)
        mode = st.radio('Assessment context', ['Automatic detection', 'PyPI distribution'], horizontal=True)
        scan = st.checkbox('Include static source inspection', help='Inspect Python source in a selected distribution archive without executing it. May take longer.')
        submitted = st.form_submit_button('Assess package', type='primary', width='stretch')
    if submitted:
        st.session_state.pop('assessment', None)
        name = name.strip()
        if not NAME.fullmatch(name) or len(name) > 214:
            st.warning('Enter a valid package name without a version or pip options.')
        else:
            try:
                with st.spinner('Assessing package…'):
                    r = request('POST', '/assess', json={'package_name': name, 'assessment_context': 'pypi' if mode == 'PyPI distribution' else 'auto', 'include_static_analysis': scan})
                    st.session_state['assessment'] = validate(r, name, mode == 'PyPI distribution')
                st.session_state.pop('history_records', None)
            except (httpx.HTTPError, httpx.InvalidURL, ValueError) as exc:
                st.error(error_message(exc))
    if 'assessment' in st.session_state:
        display(st.session_state['assessment'])
    else:
        st.info('Enter a package name to begin. No package is installed by this dashboard.')


def history_page():
    st.header('Assessment history')
    st.caption('Shared saved records may include development and automated tests. These are historical snapshots, not fresh assessments or private user histories.')
    a, b, c = st.columns([2, 1, 1])
    search = a.text_input('Search package name')
    risk = b.selectbox('Risk advisory', ['All levels', *RISK])
    limit = c.selectbox('Recent records', [25, 50, 100, 200], index=1)
    refresh = st.button('Refresh history')
    if refresh or 'history_records' not in st.session_state or st.session_state.get('history_limit') != limit:
        try:
            payload = request('GET', '/assessments', params={'limit': limit, 'offset': 0})
            if not isinstance(payload, dict) or not isinstance(payload.get('assessments'), list):
                raise ValueError('Invalid history')
            st.session_state['history_records'] = [r for r in payload['assessments'] if isinstance(r, dict) and type(r.get('id')) is int and r['id'] > 0]
            st.session_state['history_limit'] = limit
        except (httpx.HTTPError, httpx.InvalidURL, ValueError) as exc:
            st.session_state.pop('history_records', None)
            st.error(error_message(exc))
            return
    records = st.session_state['history_records']
    filtered = [r for r in records if search.casefold() in plain(r.get('package_name')).casefold() and (risk == 'All levels' or r.get('risk_level') == risk)]
    st.caption(f'{len(filtered)} matching records from {len(records)} retrieved records. Filters apply only to this retrieved set.')
    if not filtered:
        st.info('No matching saved assessments.')
        return
    st.dataframe([{'ID': r['id'], 'Package': plain(r.get('package_name')), 'Version': plain(r.get('package_version')), 'Risk': plain(r.get('risk_level')), 'Context': plain(r.get('assessment_context')), 'Recorded at': plain(r.get('created_at'))} for r in filtered], hide_index=True, width='stretch')
    lookup = {r['id']: r for r in filtered}
    selected = st.selectbox('Select a saved assessment', list(lookup), format_func=lambda i: f"#{i} — {plain(lookup[i].get('package_name'))}", index=None)
    if st.button('View saved details', disabled=selected is None):
        st.session_state.pop('history_detail', None)
        try:
            detail = request('GET', f'/assessments/{selected}')
            if not isinstance(detail, dict) or detail.get('id') != selected:
                raise ValueError('Invalid saved record')
            st.session_state['history_detail'] = (selected, validate(detail.get('result')))
        except (httpx.HTTPError, httpx.InvalidURL, ValueError) as exc:
            st.error(error_message(exc))
    detail = st.session_state.get('history_detail')
    if detail and detail[0] == selected:
        st.caption(f'Saved assessment #{selected} — no new scan performed')
        display(detail[1])


# Keep the brand together independently of Streamlit's responsive columns.
if LOGO.is_file():
    logo_data = base64.b64encode(LOGO.read_bytes()).decode('ascii')
    brand_logo = f'<img class="tps-brand-logo" src="data:image/png;base64,{logo_data}" alt="TyposquatShield logo">'
else:
    brand_logo = '<span class="tps-brand-logo" aria-hidden="true">🛡️</span>'
st.markdown(f'''<div class="tps-brand">{brand_logo}<div class="tps-brand-copy"><h1>TyposquatShield</h1><p class="tps-brand-subtitle">PYTHON PACKAGE SECURITY / PRE-INSTALLATION RISK ADVISORY</p></div></div>''', unsafe_allow_html=True)
page = st.radio('Navigation', ['Package assessment', 'Assessment history', 'About'], horizontal=True, label_visibility='collapsed')
st.divider()
if page == 'Package assessment':
    assessment_page()
elif page == 'Assessment history':
    history_page()
else:
    st.header('About TyposquatShield')
    st.write('A cloud-based machine-learning-assisted system for pre-installation PyPI package risk assessment.')
    st.write('The system combines package-name similarity, available metadata, observed release history, ML association and optional static source inspection to provide a risk advisory.')
    st.info('Low Risk is not a guarantee of safety. Caution indicates a need for additional verification. High Risk indicates concerning evidence, not confirmed malware. Not Assessed means insufficient package evidence; it is not a risk level.')
    st.write('Static inspection does not execute package code, inspect native binaries or independently assess transitive dependencies. ML labels are provisional and predictions are not verified malware probabilities.')
    st.code('pip install typosquatshield\ntps requests --no-install', language='bash')
st.divider()
st.caption('TyposquatShield • Academic research project • Risk advisory, not malware verification')
