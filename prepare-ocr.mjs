import {mkdir,copyFile} from 'node:fs/promises';

const destination=new URL('./public/ocr/',import.meta.url);
await mkdir(destination,{recursive:true});
const assets=[
 ['tesseract.js/dist/worker.min.js','worker.min.js'],
 ['tesseract.js/dist/worker.min.js.LICENSE.txt','worker.LICENSE.txt'],
 ['tesseract.js-core/tesseract-core-lstm.wasm.js','tesseract-core-lstm.wasm.js'],
 ['tesseract.js-core/LICENSE','core.LICENSE.txt'],
 ['@tesseract.js-data/eng/4.0.0_best_int/eng.traineddata.gz','eng.traineddata.gz']
];
await Promise.all(assets.map(([from,to])=>copyFile(new URL('./node_modules/'+from,import.meta.url),new URL(to,destination))));
