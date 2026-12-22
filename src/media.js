import jsQR from 'jsqr';

export async function extract(file, type, consent, stage, api) {
  if (file.size > 8 * 1024 * 1024 || !file.size) throw Error('Choose a non-empty file up to 8 MB.');
  if(type==='voice') {
    if(!consent) throw Error('Confirm permission before sending the recording.');
    let mime=file.type;
    if(mime==='audio/m4a'||mime==='audio/x-m4a'||!mime) mime=/\.m4a$/i.test(file.name)?'audio/mp4':mime;
    if(!['audio/mpeg','audio/mp4','audio/wav','audio/webm','audio/ogg','audio/x-wav'].includes(mime)) throw Error('Choose an MP3, M4A, WAV, WebM or Ogg file.');
    stage('Transcribing audio…');
    return (await api('/transcribe',{method:'POST',body:file,headers:{'Content-Type':mime,'X-Upload-Consent':'yes'}})).text;
  }
  if(file.type==='application/pdf' && type==='document') {
    stage('Extracting PDF text…');
    const [pdf,worker] = await Promise.all([import('pdfjs-dist'),import('pdfjs-dist/build/pdf.worker.min.mjs?url')]);
    pdf.GlobalWorkerOptions.workerSrc=worker.default;
    const task=pdf.getDocument({data:await file.arrayBuffer(),isEvalSupported:false,enableXfa:false});
    try {
      const doc=await task.promise, chunks=[];
      if(doc.numPages>12) throw Error('Upload a PDF of up to 12 pages.');
      for(let p=1;p<=doc.numPages;p++) {
        stage('Reading PDF page '+p+' of '+doc.numPages+'…');
        const page=await doc.getPage(p);
        chunks.push((await page.getTextContent()).items.map(i=>i.str??'').join(' '));
      }
      return chunks.join('\n');
    } finally {await task.destroy()}
  }
  if(!['image/png','image/jpeg','image/webp'].includes(file.type)) throw Error('Choose a PNG, JPEG or WebP image.');
  const bitmap=await createImageBitmap(file);
  let canvas;
  try {
    const scale=Math.min(1,2200/Math.max(bitmap.width,bitmap.height));
    canvas=document.createElement('canvas');
    canvas.width=Math.max(1,Math.round(bitmap.width*scale));
    canvas.height=Math.max(1,Math.round(bitmap.height*scale));
    const context=canvas.getContext('2d',{willReadFrequently:true});
    context.drawImage(bitmap,0,0,canvas.width,canvas.height);
    if(type==='qr'||type==='payment') {
      stage('Decoding QR image…');
      const pixels=context.getImageData(0,0,canvas.width,canvas.height);
      const result=jsQR(pixels.data,pixels.width,pixels.height);
      if(!result?.data) throw Error('No QR code was detected. Use a sharp, uncropped image with a clear border.');
      if(type==='payment'&&!/^upi:\/\//i.test(result.data)) throw Error('This code does not contain a UPI payment. Open QR Intelligence to inspect it.');
      return result.data;
    }
  } finally {bitmap.close()}
  stage('Recognizing screenshot text…');
  const {createWorker}=await import('tesseract.js');
  const worker=await createWorker('eng',1,{workerPath:'/ocr/worker.min.js',corePath:'/ocr/tesseract-core-lstm.wasm.js',langPath:'/ocr',workerBlobURL:false,logger:info=>{
    if(info.status==='recognizing text') stage('Recognizing text · '+Math.round(info.progress*100)+'%');
  }});
  try {return (await worker.recognize(canvas)).data.text}
  finally {await worker.terminate()}
}
export function download(name,content) {
  const url=URL.createObjectURL(new Blob([content],{type:'text/plain;charset=utf-8'}));
  const link=document.createElement('a');link.href=url;link.download=name;link.click();
  setTimeout(()=>URL.revokeObjectURL(url),1000);
}

