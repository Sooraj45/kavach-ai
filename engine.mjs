const rules = [
  ['urgency', /immediately|urgent|today|within \d+ (?:min|hour)|अभी|तुरंत|ತಕ್ಷಣ/i, 19, 'Time pressure', 'Pressure to act quickly can prevent independent verification.'],
  ['threat', /(?:account|service).{0,27}(?:block|suspend|close)|arrest|legal action/i, 22, 'Threat of consequences', 'The sender uses a penalty or account restriction to force action.'],
  ['credentials', /(?:update|verify|share|enter|send|confirm).{0,25}(?:kyc|otp|password|pin|seed phrase)/i, 28, 'Sensitive information request', 'The content asks for a credential or identity verification.'],
  ['authority', /bank|police|government|income tax|aadhaar|customs/i, 8, 'Authority reference', 'The sender mentions an institution whose identity is unverified.'],
  ['advance', /registration fee|processing fee|refundable deposit|security deposit|pay (?:an? )?advance/i, 34, 'Upfront fee', 'An advance payment is requested before delivery or hiring.'],
  ['returns', /guaranteed (?:returns|profit)|double your money|daily returns/i, 40, 'Unrealistic returns', 'Guaranteed investment gains are a common fraud tactic.'],
  ['pressurePay', /send money|pay now|transfer (?:money|₹|rs|\d)|scan.{0,22}(?:to receive|refund)/i, 22, 'Payment instruction', 'Verify any transfer or collect request with the recipient first.'],
  ['secrecy', /(?:don.t|do not) (?:tell|call)|keep this (?:secret|private)|new number/i, 18, 'Identity or secrecy cue', 'Call the person back on a number you already know.'],
];
export const samples = {
  kyc: {type:'message', text:'Dear customer, your bank account will be blocked today. Update your KYC immediately at https://secure-bank-verify.example/kyc to restore banking access.'},
  job: {type:'document', text:'Congratulations! You have been selected for a remote job. Pay a refundable deposit and registration fee today before your interview. Pay now to reserve your position.'},
  site: {type:'website', text:'https://secure-bank-verify.example/login?redirect=kyc'},
  qr: {type:'qr', text:'upi://pay?pa=refunddesk@demo&pn=Demo%20Refund%20Desk&am=1499&cu=INR&tn=Scan%20to%20receive%20refund'},
  voice: {type:'voice', text:'It is me. I am calling from a new number. Please transfer money immediately for an emergency. Do not tell anyone. Send money now.'},
};
export const types = ['auto','message','website','qr','payment','document','voice'];
const urlPattern = /https?:\/\/[^\s<>"']+/gi;
const privateAddress = /^(?:localhost$|\[|\d+\.\d+\.\d+\.\d+$)|\.(?:local|internal|localhost)$/i;
export function redact(value) {
  return value.replace(urlPattern, '[link removed]').replace(/upi:\/\/[^\s]+/gi,'[payment payload removed]')
    .replace(/\b[\w.%+-]+@[\w.-]+\b/g,'[identifier removed]').replace(/\d(?:[\s().-]*\d){5,}/g,'[number removed]');
}
export function analyze({text, type='auto', demo=false}) {
  const started = performance.now();
  const indicators = [];
  const agents = ['Threat Detection'];
  const add = (id, weight, label, evidence) => indicators.push({id,weight,label,evidence});
  function inspectUrl(raw) {
    try {
      const url = new URL(raw);
      if (!['http:','https:'].includes(url.protocol) || !url.hostname) throw Error();
      const host = url.hostname.toLowerCase().replace(/\.$/,'');
      if(url.protocol === 'http:') add('cleartext',16,'HTTP URL','The submitted URL uses an unencrypted scheme.');
      if(privateAddress.test(host)) add('address',22,'Numeric or local host','The destination is an address or local host instead of a public domain.');
      if(url.username || url.password) add('userinfo',35,'Misleading URL structure','Text before @ can disguise the actual destination.');
      if(host.includes('xn--')) add('idn',18,'Internationalized hostname','Compare the exact domain with the organization’s official address.');
      if(/\b(?:bit\.ly|tinyurl\.com|t\.co)$/.test(host)) add('short',22,'Shortened link','The immediate URL obscures its eventual destination.');
      if(/verify|secure|kyc|wallet|login|refund|support/.test(host.split('.').slice(0,-1).join('.'))) add('brand',24,'Account-related terms in domain','The domain uses account or verification terminology. Independently confirm ownership.');
      if(/(?:redirect|continue|returnurl|next)=/i.test(url.search)) add('redirect',12,'Redirect parameter','The link includes a parameter that may change where navigation ends.');
      return true;
    } catch {return false}
  }
  const source = text.trim();
  if(type==='auto') type = /^upi:\/\//i.test(source) ? 'payment' : /^https?:\/\/\S+$/i.test(source) ? 'website' : 'message';
  let analyzed = type!=='qr';
  for(const [id, test, weight, label, evidence] of rules) if(test.test(source)) add(id,weight,label,evidence);
  if(type==='document') agents.push('Document Analysis');
  if(type==='voice') agents.push('Voice Analysis');
  if(type==='website' || /^https?:\/\//i.test(source) && type==='qr' || source.match(urlPattern)) {
    agents.push('URL Analysis');
    const links = type==='website' ? [/^[a-z][\w+.-]*:/i.test(source) ? source : 'https://'+source] : (source.match(urlPattern) ?? []).slice(0,10);
    const valid = links.map(inspectUrl).some(Boolean);
    if(type==='website' && !valid) throw Error('Enter a valid HTTP or HTTPS URL.');
    if(valid && type!=='website' && type!=='qr') add('link',14,'Link in submitted content','Open official services directly and verify the sender independently.');
    if(type==='qr') analyzed = valid;
  }
  if(type==='payment' || /^upi:\/\//i.test(source)) {
    agents.push('Payment Risk');
    if(/^upi:\/\//i.test(source)) {
      try {
        const payment = new URL(source);
        const payee = payment.searchParams.get('pa');
        if (payment.hostname !== 'pay' || !/^[\w.-]+@[\w.-]+$/.test(payee ?? '')) add('invalidUpi',21,'Unexpected UPI payload','Verify the payee in your own trusted app.');
        if (payment.searchParams.has('am')) add('preset',21,'Preset transfer amount','Confirm whether your payment app is asking you to send money.');
        if (/refund|receive/i.test(source)) add('refund',33,'Refund wording in payment QR','A request to send money is inconsistent with a refund.');
        analyzed = true;
      } catch {add('invalidUpi',21,'Malformed UPI payload','Request the recipient details through a trusted channel.')}
    } else if (!indicators.length && !/^[\w.-]+@[\w.-]+$/.test(source)) {
      add('payment',11,'Unstructured payment details','Confirm the recipient and amount using a known contact channel.');
    }
  }
  const unique = [...new Map(indicators.map(item=>[item.id,item])).values()];
  const score = Math.min(99,unique.reduce((sum,item)=>sum+item.weight,0));
  const risk = !analyzed ? 'Unassessed' : score>=65 ? 'High risk' : score>=30 ? 'Caution' : 'Low observed risk';
  const category = !analyzed ? 'Unsupported QR payload' : unique.some(i=>i.id==='advance') ? 'Advance-fee solicitation' : unique.some(i=>i.id==='returns') ? 'Investment solicitation' : agents.includes('Payment Risk') ? 'Payment verification' : type==='voice' ? 'Transcript and impersonation cues' : score>=30 ? 'Potential phishing or social engineering' : 'General verification';
  const actions = !analyzed ? ['Leave the QR destination unopened.', 'Ask the issuer to confirm what the QR code contains through a trusted channel.'] : [
    agents.includes('Payment Risk') ? 'Confirm the payee and amount independently before authorizing any transfer.' : 'Verify the sender through a phone number, app, or website you already trust.',
    type==='voice' ? 'Call the person back on their saved number and verify the request.' : 'Keep unexpected links closed and avoid sharing passwords, OTPs, or payment details.',
    'If you already sent money or shared account details, open Emergency SOS for reporting steps.'
  ];
  agents.push('Risk Assessment','Incident Response');
  return {type,demo,score:analyzed?score:null,risk,category,indicators:unique,actions,agents,confidence:'Limited to the observed signals',
    explanation: !analyzed ? 'The decoded content is outside the supported website and payment checks.' : unique.length ? unique.map(i=>i.evidence).slice(0,3).join(' ') : 'The available rules found no strong indicators in this submission. Independently verify sensitive requests.',
    explanationSource:'Rule-based guidance',
    limitations:['Risk scores summarize observed patterns and are not fraud probabilities.',
      ...(agents.includes('URL Analysis') ? ['Passive URL inspection only. Live TLS, ownership, redirect behavior, and reputation were not checked.'] : []),
      ...(type==='voice' ? ['Transcript-based review only. Speaker identity and audio synthesis were not assessed.'] : []),
      ...(agents.includes('Payment Risk') ? ['The recipient’s identity and account status were not verified.'] : []),
      ...(type==='document' ? ['Only extracted text was analyzed. Layout, signatures and authenticity were not verified.'] : [])],
    elapsedMs:Number((performance.now()-started).toFixed(2))};
}
