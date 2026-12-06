'use strict';
const $ = id => document.getElementById(id);
const form = $('report');
const paymentFields = ['teacher', 'className', 'iban', 'holder', 'address', 'city'];
const fields = [...paymentFields, 'date'];
const blank = () => ({what:'', where:'', amount:'', files:[]});
const today = () => new Date(Date.now() - new Date().getTimezoneOffset()*60000).toISOString().slice(0,10);
let state = {details:{}, items:[blank()]};
let pdfUrl;
let saving = Promise.resolve();
const snapshotState = () => JSON.parse(JSON.stringify(state));
const db = new Promise((resolve, reject) => {
  const req = indexedDB.open('schattdorf-spesenrapport', 1);
  req.onupgradeneeded = () => req.result.createObjectStore('drafts');
  req.onsuccess = () => resolve(req.result);
  req.onerror = () => reject(req.error);
});
function storage(database, write, value) {
  return new Promise((resolve,reject) => {
    const tx = database.transaction('drafts', write ? 'readwrite' : 'readonly');
    const store = tx.objectStore('drafts');
    const req = write ? store.put(value, 'current') : store.get('current');
    tx.oncomplete = () => resolve(req.result);
    tx.onabort = () => reject(tx.error);
  });
}
function status(message) { $('status').textContent = message; }
function save() {
  const snapshot = snapshotState();
  $('result').hidden = true;
  status('Entwurf wird gespeichert …');
  saving = saving.then(async () => {
    try { await storage(await db, true, snapshot); status('Entwurf in diesem Browser gespeichert.'); }
    catch { status('Lokales Speichern fehlgeschlagen. Bitte eine Sicherung exportieren.'); }
  });
}
function cents(value) {
  const clean = value.trim().replace(/['’\s]/g,'').replace(',','.');
  if (!/^\d{1,9}(\.\d{1,2})?$/.test(clean)) return null;
  const [whole, fraction = ''] = clean.split('.');
  return +whole * 100 + Number(fraction.padEnd(2,'0'));
}
const money = amount => (amount / 100).toFixed(2);
function total() {
  const sum = state.items.reduce((a,item) => a + (cents(item.amount) ?? 0),0);
  $('total').textContent = 'CHF ' + money(sum);
  return sum;
}
function change() { total(); save(); }
function readData(file) {
  return new Promise((resolve,reject) => {
    const reader = new FileReader();
    reader.onload = () => resolve(reader.result);
    reader.onerror = () => reject(reader.error);
    reader.readAsDataURL(file);
  });
}
function captureCanvas(source,width,height) {
  const ratio = Math.min(1,2400/Math.max(width,height));
  const canvas = document.createElement('canvas');
  canvas.width = Math.max(1,Math.round(width*ratio));
  canvas.height = Math.max(1,Math.round(height*ratio));
  const ctx = canvas.getContext('2d',{alpha:false});
  ctx.fillStyle = 'white';
  ctx.fillRect(0,0,canvas.width,canvas.height);
  ctx.drawImage(source,0,0,canvas.width,canvas.height);
  return canvas;
}
function scanCamera() {
  const dialog = $('scan-dialog');
  const video = $('scan-video');
  const capture = $('scan-capture');
  const message = $('scan-status');
  let photo = null;
  let closed = false;
  let stream;
  const stop = () => {
    stream?.getTracks().forEach(track => track.stop());
    video.srcObject = null;
    video.hidden = true;
    capture.disabled = true;
  };
  capture.disabled = true;
  message.textContent = 'Kamera wird geöffnet …';
  return new Promise(resolve => {
    dialog.addEventListener('close',() => {
      closed = true;
      stop();
      resolve(photo);
    },{once:true});
    $('scan-cancel').onclick = () => dialog.close();
    capture.onclick = () => {
      if (video.readyState < 2 || !video.videoWidth || !video.videoHeight) return;
      photo = captureCanvas(video,video.videoWidth,video.videoHeight);
      dialog.close();
    };
    dialog.showModal();
    async function startCamera() {
      try {
        stream = await navigator.mediaDevices.getUserMedia({
          audio:false,
          video:{facingMode:{ideal:'environment'},width:{ideal:1920},height:{ideal:1080}}
        });
        if (closed || !dialog.open) {
          stream.getTracks().forEach(track => track.stop());
          return;
        }
        video.srcObject = stream;
        video.hidden = false;
        await video.play();
        if (closed || !dialog.open) return;
        message.textContent = 'Halte den Beleg vollständig im Bild.';
        capture.disabled = false;
      } catch (error) {
        if (closed || !dialog.open) return;
        stop();
        message.textContent = error.name === 'NotAllowedError' ?
          'Bitte erlaube den Kamerazugriff in den Website-Einstellungen und öffne den Scanner erneut.' :
          'Die Kamera ist in diesem Browser gerade nicht verfügbar.';
      }
    }
    startCamera();
  });
}
// Map a rectangle to the four corners selected in the source photo.
function receiptTransform([a,b,c,d]) {
  const dx1 = b.x-c.x, dx2 = d.x-c.x, dx3 = a.x-b.x+c.x-d.x;
  const dy1 = b.y-c.y, dy2 = d.y-c.y, dy3 = a.y-b.y+c.y-d.y;
  const det = dx1*dy2-dx2*dy1;
  const g = (dx3*dy2-dx2*dy3)/det;
  const h = (dx1*dy3-dx3*dy1)/det;
  return {
    ax:b.x-a.x+g*b.x, bx:d.x-a.x+h*d.x, cx:a.x,
    ay:b.y-a.y+g*b.y, by:d.y-a.y+h*d.y, cy:a.y, g, h
  };
}
function receiptDimensions(corners) {
  const [a,b,c,d] = corners;
  const distance = (p,q) => Math.hypot(p.x-q.x,p.y-q.y);
  return {
    width:Math.max(distance(a,b),distance(d,c)),
    height:Math.max(distance(a,d),distance(b,c))
  };
}
function cropReceipt(source, corners) {
  const {width,height} = receiptDimensions(corners);
  const scale = Math.min(1,2400/Math.max(width,height));
  const output = document.createElement('canvas');
  output.width = Math.max(1,Math.round(width*scale));
  output.height = Math.max(1,Math.round(height*scale));
  const ctx = output.getContext('2d');
  const result = ctx.createImageData(output.width,output.height);
  const input = source.getContext('2d').getImageData(0,0,source.width,source.height).data;
  const {ax,bx,cx,ay,by,cy,g,h} = receiptTransform(corners);
  for (let y=0;y<output.height;y++) {
    const v = (y+.5)/output.height;
    for (let x=0;x<output.width;x++) {
      const u = (x+.5)/output.width;
      const w = 1+g*u+h*v;
      const sx = Math.min(source.width-1,Math.max(0,Math.floor((ax*u+bx*v+cx)/w)));
      const sy = Math.min(source.height-1,Math.max(0,Math.floor((ay*u+by*v+cy)/w)));
      const from = (sy*source.width+sx)*4;
      const to = (y*output.width+x)*4;
      result.data[to] = input[from];
      result.data[to+1] = input[from+1];
      result.data[to+2] = input[from+2];
      result.data[to+3] = 255;
    }
  }
  ctx.putImageData(result,0,0);
  return output.toDataURL('image/jpeg',.94);
}
async function detectDocumentCorners(source) {
  try {
    const {scanDocument} = await import('./scanic.js');
    const result = await scanDocument(source, {mode:'detect', minDetectionConfidence:.5});
    if (!result.success || !result.corners) return null;
    const {topLeft,topRight,bottomRight,bottomLeft} = result.corners;
    return [topLeft,topRight,bottomRight,bottomLeft];
  } catch (error) {
    console.warn('Automatische Belegerkennung fehlgeschlagen.',error);
    return null;
  }
}
function cropPhoto(source, detectedCorners) {
  const dialog = $('crop-dialog');
  const preview = $('crop-preview');
  const apply = $('crop-apply');
  const format = $('crop-format');
  let manualFormat = false;
  const ctx = preview.getContext('2d');
  const scale = Math.min(1,800/Math.max(source.width,source.height));
  preview.width = Math.max(1,Math.round(source.width*scale));
  preview.height = Math.max(1,Math.round(source.height*scale));
  const initialCorners = () => [
    {x:preview.width*.12,y:preview.height*.07},
    {x:preview.width*.88,y:preview.height*.07},
    {x:preview.width*.88,y:preview.height*.93},
    {x:preview.width*.12,y:preview.height*.93}
  ];
  const suggestedCorners = detectedCorners?.map(({x,y}) => ({
    x:Math.max(0,Math.min(preview.width,x*preview.width/source.width)),
    y:Math.max(0,Math.min(preview.height,y*preview.height/source.height))
  }));
  let corners = suggestedCorners ?? initialCorners();
  let drag;
  let cropped = null;
  function redraw() {
    ctx.drawImage(source,0,0,preview.width,preview.height);
    ctx.fillStyle = 'rgba(0,0,0,.55)';
    ctx.beginPath();
    ctx.rect(0,0,preview.width,preview.height);
    corners.forEach(({x,y},index) => index ? ctx.lineTo(x,y) : ctx.moveTo(x,y));
    ctx.closePath();
    ctx.fill('evenodd');
    ctx.beginPath();
    corners.forEach(({x,y},index) => index ? ctx.lineTo(x,y) : ctx.moveTo(x,y));
    ctx.closePath();
    const unit = preview.width / (preview.clientWidth || preview.width);
    ctx.strokeStyle = '#168bf2';
    ctx.lineWidth = 2*unit;
    ctx.stroke();
    for (const {x,y} of corners) {
      ctx.beginPath();
      ctx.arc(x,y,8*unit,0,2*Math.PI);
      ctx.fillStyle = '#fff';
      ctx.fill();
      ctx.stroke();
    }
    const valid = corners.every((a,index) => {
      const b = corners[(index+1)%4], c = corners[(index+2)%4];
      return (b.x-a.x)*(c.y-b.y)-(b.y-a.y)*(c.x-b.x)>4;
    });
    if (valid && !manualFormat) {
      const {width,height} = receiptDimensions(corners);
      format.value = height >= 1.85*width ? 'receipt' : 'page';
    }
    apply.disabled = !valid;
    $('crop-instruction').textContent = valid ?
      'Ziehe bei Bedarf die weissen Punkte auf die Belegecken. Der abgedunkelte Bereich wird entfernt.' :
      'Ziehe die Punkte so, dass sich die Rahmenlinien nicht kreuzen.';
  }
  preview.onpointerdown = event => {
    if (drag || event.button!==0) return;
    const box = preview.getBoundingClientRect();
    const x = event.clientX-box.left, y = event.clientY-box.top;
    const distances = corners.map(point =>
      Math.hypot(x-point.x*box.width/preview.width,y-point.y*box.height/preview.height)
    );
    const nearest = Math.min(...distances);
    if (nearest>36) return;
    const index = distances.indexOf(nearest);
    drag = {index,id:event.pointerId,x:event.clientX,y:event.clientY,corner:corners[index]};
    preview.setPointerCapture(event.pointerId);
  };
  preview.onpointermove = event => {
    if (drag?.id !== event.pointerId) return;
    const box = preview.getBoundingClientRect();
    corners[drag.index] = {
      x:Math.max(0,Math.min(preview.width,drag.corner.x+(event.clientX-drag.x)*preview.width/box.width)),
      y:Math.max(0,Math.min(preview.height,drag.corner.y+(event.clientY-drag.y)*preview.height/box.height))
    };
    redraw();
  };
  preview.onlostpointercapture = () => { drag = undefined; };
  $('crop-reset').onclick = () => { corners = initialCorners(); redraw(); };
  format.onchange = () => { manualFormat = true; };
  $('crop-cancel').onclick = () => dialog.close();
  return new Promise((resolve,reject) => {
    apply.onclick = () => {
      try {
        const points = corners.map(({x,y})=>({
          x:x*source.width/preview.width,y:y*source.height/preview.height
        }));
        cropped = {data:cropReceipt(source,points),mode:format.value};
      } catch (error) {
        reject(error);
      }
      dialog.close();
    };
    dialog.addEventListener('close',() => resolve(cropped),{once:true});
    dialog.showModal();
    redraw();
  });
}
async function markPrivatePurchases(file, amount) {
  const dialog = $('private-dialog');
  const canvas = $('private-canvas');
  const field = $('private-amount');
  const undo = $('private-undo');
  const img = new Image();
  img.src = file.data;
  await img.decode();
  canvas.width = img.naturalWidth;
  canvas.height = img.naturalHeight;
  const ctx = canvas.getContext('2d');
  const marks = (file.marks ?? []).slice();
  let draft;
  let result = null;
  field.value = amount;
  field.setCustomValidity('');
  field.oninput = () => field.setCustomValidity('');
  function redraw() {
    ctx.drawImage(img,0,0);
    ctx.strokeStyle = '#000000';
    ctx.lineWidth = (5*96/72)*canvas.width/(canvas.clientWidth || canvas.width);
    ctx.lineCap = 'round';
    for (const [x1,y1,x2,y2] of draft ? [...marks,draft.line] : marks) {
      ctx.beginPath();
      ctx.moveTo(x1*canvas.width,y1*canvas.height);
      ctx.lineTo(x2*canvas.width,y2*canvas.height);
      ctx.stroke();
    }
    undo.disabled = !marks.length;
  }
  function point(event) {
    const box = canvas.getBoundingClientRect();
    const unit = value => Math.max(0,Math.min(1,value));
    return [unit((event.clientX-box.left)/box.width),unit((event.clientY-box.top)/box.height)];
  }
  canvas.onpointerdown = event => {
    if (draft || event.button !== 0) return;
    const start = point(event);
    draft = {id:event.pointerId,line:[...start,...start]};
    canvas.setPointerCapture(event.pointerId);
  };
  canvas.onpointermove = event => {
    if (draft?.id !== event.pointerId) return;
    draft.line.splice(2,2,...point(event));
    redraw();
  };
  canvas.onpointerup = event => {
    if (draft?.id !== event.pointerId) return;
    draft.line.splice(2,2,...point(event));
    const [x1,y1,x2,y2] = draft.line;
    if (Math.hypot(x2-x1,y2-y1)>.002) marks.push(draft.line);
    draft = null;
    redraw();
  };
  canvas.onlostpointercapture = () => { draft = null; redraw(); };
  undo.onclick = () => { marks.pop(); redraw(); };
  $('private-cancel').onclick = () => dialog.close();
  $('private-apply').onclick = () => {
    const value = cents(field.value);
    if (value === null) {
      field.setCustomValidity('Bitte einen gültigen Spesenbetrag in CHF eingeben.');
      field.reportValidity();
      return;
    }
    result = {marks,amount:money(value)};
    dialog.close();
  };
  return new Promise(resolve => {
    dialog.addEventListener('close',() => resolve(result),{once:true});
    dialog.showModal();
    redraw();
  });
}
function renderFiles(node, item) {
  const list = node.querySelector('.attachments');
  list.replaceChildren();
  item.files.forEach((file,index) => {
    const li = document.createElement('li');
    const name = document.createElement('span');
    name.textContent = file.name;
    const mode = document.createElement('select');
    mode.setAttribute('aria-label','Druckformat für ' + file.name);
    mode.add(new Option('Kassenbeleg · 8 cm','receipt'));
    mode.add(new Option(file.kind === 'pdf' ? 'Originalgrösse (PDF)' : 'Anderer Beleg · eigene A4-Seite','page'));
    if (file.kind === 'image') {
      mode.add(new Option('Originalgrösse A4','a4'));
      mode.add(new Option('Originalgrösse A5','a5'));
    }
    mode.value = file.mode;
    mode.onchange = () => { file.mode = mode.value; save(); };
    const remove = document.createElement('button');
    remove.type = 'button';
    remove.className = 'unlink';
    remove.textContent = 'Entfernen';
    remove.setAttribute('aria-label',file.name + ' entfernen');
    remove.onclick = () => { item.files.splice(index,1); renderFiles(node,item); save(); };
    li.append(name,mode);
    if (file.kind === 'image') {
      const mark = document.createElement('button');
      mark.type = 'button';
      mark.className = 'outline';
      mark.textContent = file.marks?.length ? 'Markierungen bearbeiten' : 'Privatkäufe markieren';
      mark.onclick = async () => {
        if (attaching) return;
        attaching++;
        try {
          const result = await markPrivatePurchases(file,item.amount);
          const position = state.items.indexOf(item);
          if (!result || position < 0 || !item.files.includes(file)) return;
          file.marks = result.marks;
          item.amount = result.amount;
          const current = $('expenses').children[position];
          const input = current.querySelector('[name=amount]');
          input.value = result.amount;
          input.setCustomValidity('');
          renderFiles(current,item);
          change();
        } catch {
          alert('Der Beleg konnte nicht zum Markieren geöffnet werden.');
        } finally { attaching--; }
      };
      li.append(mark);
    }
    li.append(remove);
    list.append(li);
  });
}
let attaching = 0;
function render() {
  for (const key of fields) form.elements[key].value = state.details[key] || (key === 'date' ? today() : '');
  updatePaymentBackup();
  $('expenses').replaceChildren();
  state.items.forEach((item,index) => $('expenses').append(renderPosition(item,index)));
  total();
}
function renderPosition(item,index) {
  const node = $('position').content.firstElementChild.cloneNode(true);
  node.querySelector('h3').textContent = 'Position ' + (index + 1);
  node.querySelector('.remove').onclick = () => {
    if ((item.files.length || item.what || item.where || item.amount) && !confirm('Diese Position samt Belegen entfernen?')) return;
    state.items.splice(index,1);
    if (!state.items.length) state.items.push(blank());
    render(); change();
  };
  for (const key of ['what','where','amount']) {
    const input = node.querySelector('[name='+key+']');
    input.value = item[key];
    input.oninput = () => { input.setCustomValidity(''); item[key] = input.value; change(); };
  }
  node.querySelector('.scan').onclick = async () => {
    if (attaching) return alert('Bitte schliesse zuerst die laufende Belegerfassung ab.');
    attaching++;
    try {
      const photo = await scanCamera();
      if (!photo || !state.items.includes(item)) return;
      const corners = await detectDocumentCorners(photo);
      const cropped = await cropPhoto(photo,corners);
      const position = state.items.indexOf(item);
      if (!cropped || position < 0) return;
      item.files.push({name:'Dokumentscan.jpg',kind:'image',...cropped});
      renderFiles($('expenses').children[position],item);
      save();
    } catch (error) {
      console.error(error);
      alert('Der Dokumentenscan konnte nicht übernommen werden.');
    } finally { attaching--; }
  };
  for (const input of node.querySelectorAll('[type=file]')) input.onchange = async () => {
    const files = Array.from(input.files);
    input.value = '';
    if (attaching) return alert('Bitte schliesse zuerst die laufende Belegerfassung ab.');
    attaching++;
    try {
      const errors = [];
      for (const file of files) {
        try {
          const data = await readData(file);
          const pdf = await PDFLib.PDFDocument.load(data);
          const narrow = pdf.getPageCount() > 0 && pdf.getPages().every(page => {
            const {width,height} = page.getCropBox();
            return (page.getRotation().angle % 180 === 0 ? width : height) <= 260;
          });
          item.files.push({name:file.name,kind:'pdf',data,mode:narrow ? 'receipt' : 'page'});
        } catch { errors.push(file.name); }
      }
      if (state.items.includes(item)) {
        renderFiles($("expenses").children[state.items.indexOf(item)],item);
        save();
      }
      if (errors.length) alert('Diese Dateien konnten nicht gelesen werden: ' + errors.join(', ') + '. Bitte als PDF sichern und erneut hinzufügen.');
    } finally { attaching--; }
  };
  renderFiles(node,item);
  return node;
}
for (const key of fields) form.elements[key].oninput = () => {
  const value = form.elements[key].value;
  if (key === 'date' && !value) delete state.details.date;
  else state.details[key] = value;
  if (paymentFields.includes(key)) updatePaymentBackup(false);
  save();
};
function refreshDefaultDate() {
  if (!state.details.date) form.elements.date.value = today();
}
form.elements.date.onblur = refreshDefaultDate;
document.addEventListener('visibilitychange', () => {
  if (!document.hidden) refreshDefaultDate();
});
$('add').onclick = () => {
  const item = blank();
  const node = renderPosition(item,state.items.length);
  state.items.push(item);
  $('expenses').append(node);
  node.querySelector('[name=what]').focus();
  node.scrollIntoView({block:'nearest'});
  save();
};
$('clear').onclick = () => {
  if ($('pdf').disabled) return;
  if (!confirm('Alle Positionen und Belege löschen? Die Angaben zur Auszahlung bleiben gespeichert.')) return;
  const details = {...state.details};
  delete details.date;
  state = {details, items:[blank()]};
  render();
  save();
};
const paymentTipKey = 'spesenbeleg-payment-tip-dismissed';
let paymentTipDismissed = false;
try { paymentTipDismissed = localStorage.getItem(paymentTipKey) === '1'; } catch { /* The hint remains available. */ }
function updatePaymentBackup(showTip = true) {
  $('payment-export').disabled = !paymentFields.some(key => state.details[key]?.trim());
  if (showTip) {
    const hidden = paymentTipDismissed || !state.details.iban?.trim();
    $('payment-tip').hidden = hidden;
    $('payment-later').hidden = hidden;
  }
}
function dismissPaymentTip() {
  paymentTipDismissed = true;
  try { localStorage.setItem(paymentTipKey,'1'); } catch { /* Dismiss for this session. */ }
  updatePaymentBackup();
}
form.elements.iban.onchange = () => updatePaymentBackup();
$('payment-later').onclick = dismissPaymentTip;
function downloadJson(value, filename) {
  const url = URL.createObjectURL(new Blob([JSON.stringify(value)],{type:'application/json'}));
  const link = document.createElement('a');
  link.href = url;
  link.download = filename;
  link.click();
  setTimeout(() => URL.revokeObjectURL(url),60000);
}
$('payment-export').onclick = () => {
  const details = Object.fromEntries(paymentFields.map(key => [key,state.details[key] ?? '']));
  downloadJson({type:'spesenbeleg-auszahlungsangaben',version:1,details}, 'Spesenbeleg-Auszahlungsangaben.json');
  dismissPaymentTip();
  $('payment-status').textContent = 'Die Datei findest du auf dem iPhone oder iPad unter «Dateien» → «Downloads». Wähle sie später über «Angaben wiederherstellen» aus.';
};
$('payment-import').onchange = async event => {
  const file = event.target.files[0];
  event.target.value = '';
  if (!file) return;
  const message = $('payment-status');
  try {
    const backup = JSON.parse(await file.text());
    if (backup?.type !== 'spesenbeleg-auszahlungsangaben' || backup.version !== 1 ||
        !backup.details || !paymentFields.every(key => typeof backup.details[key] === 'string' && backup.details[key].length <= 90)) {
      throw Error('Ungültige Sicherung');
    }
    if (paymentFields.some(key => state.details[key]?.trim() && state.details[key] !== backup.details[key]) &&
        !confirm('Die vorhandenen Auszahlungsangaben durch die Angaben aus der Sicherung ersetzen?')) return;
    for (const key of paymentFields) {
      state.details[key] = backup.details[key];
      form.elements[key].value = backup.details[key];
    }
    dismissPaymentTip();
    save();
    message.textContent = 'Auszahlungsangaben wiederhergestellt.';
  } catch {
    message.textContent = 'Diese Datei enthält keine gültige Sicherung der Auszahlungsangaben.';
  }
};
$('backup').onclick = () => {
  if (attaching) return alert('Bitte warten, bis die Dateien fertig hinzugefügt sind.');
  downloadJson({version:1,...state},'Spesenbeleg-Sicherung-' + today() + '.json');
};
function validBackup(value) {
  return value?.version === 1 && value.details && fields.every(key => value.details[key] === undefined || typeof value.details[key] === 'string') &&
    Array.isArray(value.items) && value.items.length > 0 && value.items.every(item =>
    item && ['what','where','amount'].every(key => typeof item[key] === 'string') &&
    Array.isArray(item.files) && item.files.every(file => file && typeof file.name === 'string' &&
    (['page','receipt'].includes(file.mode) || (file.kind === 'image' && ['a4','a5'].includes(file.mode))) && typeof file.data === 'string' &&
    ((file.kind === 'image' && file.data.startsWith('data:image/jpeg;base64,') &&
     (file.marks === undefined || Array.isArray(file.marks) && file.marks.every(mark =>
       Array.isArray(mark) && mark.length === 4 && mark.every(n => Number.isFinite(n) && n >= 0 && n <= 1)))) ||
     (file.kind === 'pdf' && /^data:[^,]*;base64,/i.test(file.data)))));
}
$('restore').onchange = async event => {
  const file = event.target.files[0];
  event.target.value = '';
  if (!file) return;
  try {
    const data = JSON.parse(await file.text());
    if (!validBackup(data)) throw Error();
    if (!confirm('Den aktuellen Entwurf durch diese Sicherung ersetzen?')) return;
    state = {details:data.details,items:data.items};
    render(); save();
  } catch { alert('Diese Datei ist keine gültige Spesenbeleg-Sicherung.'); }
};
const mm = value => value * 72 / 25.4;
const paper = [mm(210), mm(297)];
const edge = mm(13);
const receiptWidth = mm(80);
const receiptGap = mm(5);
const receiptSpace = paper[1] - 2*edge - 55;
const decode = data => Uint8Array.from(atob(data.slice(data.indexOf(',')+1)), char => char.charCodeAt(0));
function printable(font, value) {
  return [...String(value ?? '').replace(/\s/g,' ')].map(char => {
    try { font.encodeText(char); return char; } catch { return '?'; }
  }).join('');
}
function wrap(font, value, size, width) {
  const words = printable(font,value).trim().split(/ +/);
  const lines = [];
  let line = '';
  for (const word of words) {
    const next = line ? line + ' ' + word : word;
    if (font.widthOfTextAtSize(next,size) <= width) { line = next; continue; }
    if (line) lines.push(line);
    line = '';
    for (const char of word) {
      if (font.widthOfTextAtSize(line+char,size)>width) { lines.push(line); line = ''; }
      line += char;
    }
  }
  return [...lines,line];
}
async function makePdf(report) {
  const {PDFDocument,StandardFonts,rgb,degrees,pushGraphicsState,popGraphicsState,rectangle,clip,endPath} = PDFLib;
  const pdf = await PDFDocument.create();
  pdf.setTitle('Spesenbeleg – Schule Schattdorf');
  const regular = await pdf.embedFont(StandardFonts.Helvetica);
  const bold = await pdf.embedFont(StandardFonts.HelveticaBold);
  const logo = await pdf.embedPng(await (await fetch('logo.png')).arrayBuffer());
  const ink = rgb(.12,.14,.16);
  const rule = rgb(.45,.49,.54);
  const width = paper[0]-2*edge;
  const columns = [edge, edge+width*.71, edge+width*.855, paper[0]-edge];
  const write = (page,value,x,y,size=10,font=regular) => page.drawText(printable(font,value),{x,y,size,font,color:ink});
  const line = (page,x,y,x2,y2) => page.drawLine({start:{x,y},end:{x:x2,y:y2},color:rule,thickness:.5});
  function header(title, showLogo = false) {
    const page = pdf.addPage(paper);
    write(page,title,edge,paper[1]-edge-16,20,bold);
    if (showLogo) {
      const dims = logo.scaleToFit(mm(33),mm(12));
      page.drawImage(logo,{...dims,x:paper[0]-edge-dims.width,y:paper[1]-edge-dims.height});
    }
    return page;
  }
  let page = header('Spesenbeleg', true);
  let y = paper[1]-edge-mm(28);
  const pairs = [['Lehrperson','teacher','Klasse / Fachbereich','className'],['IBAN','iban','lautend auf','holder'],['Adresse','address','PLZ/Ort','city']];
  const rightOffset = bold.widthOfTextAtSize(pairs[0][2],10)+10;
  for (const [left,leftKey,right,rightKey] of pairs) {
    const half = width/2;
    const l = wrap(regular,report.details[leftKey],10,half-88);
    const r = wrap(regular,report.details[rightKey],10,half-rightOffset-15);
    const overflow = Math.max(l.length,r.length);
    write(page,left,edge,y,10,bold);
    write(page,right,edge+half,y,10,bold);
    for (const [values,base,offset] of [[l,edge,73],[r,edge+half,rightOffset]]) {
      const x = base+offset;
      values.forEach((value,i)=>write(page,value,x,y-i*13));
      line(page,x,y-5-(overflow-1)*13,base+half-14,y-5-(overflow-1)*13);
    }
    y -= 27+(overflow-1)*13;
  }
  y -= 15;
  function row(lines,amount,height,heading=false,font=regular) {
    if (heading) page.drawRectangle({x:edge,y:y-height,width,height,color:rgb(.92,.94,.96)});
    line(page,edge,y,columns[3],y);
    line(page,edge,y-height,columns[3],y-height);
    for (const x of columns) line(page,x,y,x,y-height);
    lines.forEach((value,i)=>write(page,value,edge+7,y-15-i*13,10,font));
    if (amount) {
      const x = heading ? columns[1]+7 : columns[2]-7-font.widthOfTextAtSize(amount,10);
      write(page,amount,x,y-15,10,font);
    }
    if (heading) write(page,'Konto',columns[2]+7,y-15,10,bold);
    y -= height;
  }
  const tableHead = () => row(['Anschaffung'],'Betrag',23,true,bold);
  tableHead();
  let sum = 0;
  const items = report.items.filter(item=>item.what || item.where || item.amount || item.files.length);
  for (const [index,item] of items.entries()) {
    const label = (index+1) + '. ' + [item.what,item.where].filter(Boolean).join(' – ');
    const lines = wrap(regular,label,10,columns[1]-edge-14);
    const height = Math.max(29,lines.length*13+12);
    if (y-height < edge+95) {
      page = header('Spesenbeleg · Fortsetzung');
      y = paper[1]-edge-mm(27);
      tableHead();
    }
    const amount = cents(item.amount);
    sum += amount;
    row(lines,money(amount),height);
  }
  if (items.length < 6) {
    for (let i=items.length;i<6;i++) row([],null,29);
  }
  row(['Total in CHF'],money(sum),29,false,bold);
  y = edge + 55;
  const date = (report.details.date || today()).split('-').reverse().join('.');
  for (const [label, value] of [['Datum:',date],['Unterschrift:',''],['Visum SL:','']]) {
    write(page,label,edge,y,10);
    if (value) write(page,value,edge+83,y,10);
    line(page,edge+83,y-4,edge+mm(109),y-4);
    y -= 25;
  }

  const slips = [];
  const invoices = [];
  for (const [index,item] of items.entries()) {
    for (const file of item.files) {
      const label = 'Position ' + (index+1) + ' · ' + (item.what || item.where);
      try {
        const bytes = decode(file.data);
        if (file.kind === 'pdf') {
          const source = await PDFDocument.load(bytes);
          if (file.mode === 'page') { invoices.push({source}); continue; }
          for (const original of source.getPages()) {
            const box = original.getCropBox();
            if (!original.node.Contents()) continue;
            const graphic = await pdf.embedPage(original,{left:box.x,bottom:box.y,right:box.x+box.width,top:box.y+box.height});
            const angle = ((-original.getRotation().angle%360)+360)%360;
            slips.push({graphic,label,angle,image:false});
          }
        } else {
          const graphic = await pdf.embedJpg(bytes);
          const marks = file.marks?.length ? file.marks : null;
          const amount = marks ? 'Spesenbetrag: CHF ' + money(cents(item.amount)) : null;
          if (file.mode !== 'receipt') invoices.push({graphic,label,mode:file.mode,marks,amount});
          else slips.push({graphic,label,angle:0,image:true,marks,amount});
        }
      } catch { throw Error('Der Beleg «' + file.name + '» konnte nicht ins PDF übernommen werden.'); }
    }
  }
  function drawPrivateMarks(sheet,marks,amount,x,y,width,height) {
    if (!marks) return;
    for (const [x1,y1,x2,y2] of marks) {
      sheet.drawLine({
        start:{x:x+x1*width,y:y+(1-y1)*height},
        end:{x:x+x2*width,y:y+(1-y2)*height},
        color:rgb(0,0,0),thickness:5
      });
    }
    write(sheet,amount,x,y-12,9,bold);
  }
  const sizedSlips = slips.map(slip => {
    const rotated = slip.angle%180 !== 0;
    const width = rotated ? slip.graphic.height : slip.graphic.width;
    const height = rotated ? slip.graphic.width : slip.graphic.height;
    const footer = slip.marks ? 14 : 0;
    const scale = Math.min(receiptWidth/width,(receiptSpace-18-footer)/height);
    return {...slip,scale,width:width*scale,height:height*scale,footer};
  });
  // Pack the tallest receipts first without splitting them across pages.
  const slots = [];
  sizedSlips.sort((a,b)=>b.height-a.height);
  for (const slip of sizedSlips) {
    const required = slip.height+18+slip.footer;
    let slot = slots.find(candidate=>candidate.remaining>=required-.001);
    if (!slot) {
      slot = {remaining:receiptSpace,slips:[]};
      slots.push(slot);
    }
    slot.slips.push(slip);
    slot.remaining -= required;
  }
  for (let i=0;i<slots.length;i+=2) {
    const sheet = header('Belege');
    slots.slice(i,i+2).forEach((slot,column) => {
      const x = (paper[0]-2*receiptWidth-receiptGap)/2+column*(receiptWidth+receiptGap);
      let top = paper[1]-edge-55;
      for (const {graphic,angle,image,scale,width,height,label,marks,amount,footer} of slot.slips) {
        const full = printable(regular,label);
        const prefix = label.split(' · ')[0];
        write(sheet,regular.widthOfTextAtSize(full,9) <= receiptWidth ? full : prefix,x,top-9,9);
        const bottom = top-13-height;
        sheet.pushOperators(pushGraphicsState(),rectangle(x,bottom,width,height),clip(),endPath());
        const options = {
          x:x+([90,180].includes(angle)?width:0),
          y:bottom+([180,270].includes(angle)?height:0),
          width:graphic.width*scale,height:graphic.height*scale,rotate:degrees(angle)
        };
        if (image) sheet.drawImage(graphic,options);
        else sheet.drawPage(graphic,options);
        sheet.pushOperators(popGraphicsState());
        drawPrivateMarks(sheet,marks,amount,x,bottom,width,height);
        top -= height+18+footer;
      }
    });
  }
  for (const invoice of invoices) {
    if (invoice.source) {
      for (const copied of await pdf.copyPages(invoice.source,invoice.source.getPageIndices())) pdf.addPage(copied);
    } else if (invoice.mode === 'a4' || invoice.mode === 'a5') {
      const {graphic} = invoice;
      const size = invoice.mode === 'a4' ? paper : [mm(148), mm(210)];
      const [width,height] = graphic.width > graphic.height ? [...size].reverse() : size;
      const sheet = pdf.addPage([width,height]);
      const margin = invoice.marks ? edge : 0;
      const footer = invoice.marks ? 14 : 0;
      const dims = graphic.scaleToFit(width-2*margin,height-2*margin-footer);
      const x = (width-dims.width)/2, y = (height-dims.height+footer)/2;
      sheet.drawImage(graphic,{...dims,x,y});
      drawPrivateMarks(sheet,invoice.marks,invoice.amount,x,y,dims.width,dims.height);
    } else {
      const sheet = header('Belege');
      write(sheet,wrap(regular,invoice.label,10,width)[0],edge,paper[1]-edge-52);
      const footer = invoice.marks ? 14 : 0;
      const dims = invoice.graphic.scaleToFit(width,paper[1]-2*edge-70-footer);
      const x = (paper[0]-dims.width)/2, y = paper[1]-edge-68-dims.height;
      sheet.drawImage(invoice.graphic,{...dims,x,y});
      drawPrivateMarks(sheet,invoice.marks,invoice.amount,x,y,dims.width,dims.height);
    }
  }
  return pdf.save();
}
const useMobilePdfActions = /iPad|iPhone|iPod/.test(navigator.userAgent) ||
  (navigator.platform === 'MacIntel' && navigator.maxTouchPoints > 1);
form.noValidate = true;
form.onsubmit = async event => {
  event.preventDefault();
  if (attaching) return alert('Bitte warten, bis die Dateien fertig hinzugefügt sind.');
  const nodes = [...$('expenses').children];
  for (const [index,item] of state.items.entries()) {
    if (!(item.what || item.where || item.amount || item.files.length)) continue;
    const [key,message] = !item.what.trim() ? ['what','Bitte erfassen, was gekauft wurde.'] :
      !item.where.trim() ? ['where','Bitte den Einkaufsort eingeben.'] :
      cents(item.amount) === null ? ['amount','Bitte einen CHF-Betrag mit höchstens zwei Nachkommastellen eingeben.'] : [];
    if (key) {
      const input = nodes[index].querySelector('[name='+key+']');
      input.setCustomValidity(message);
      input.reportValidity();
      return;
    }
  }
  const snapshot = snapshotState();
  const preview = useMobilePdfActions ? null : window.open('', '_blank');
  if (preview) {
    preview.opener = null;
    preview.document.title = 'Spesenbeleg';
    preview.document.body.textContent = 'PDF wird erstellt …';
  }
  $('pdf').disabled = true;
  $('pdf').textContent = 'PDF wird erstellt …';
  try {
    const bytes = await makePdf(snapshot);
    if (pdfUrl) URL.revokeObjectURL(pdfUrl);
    const pdf = new Blob([bytes],{type:'application/pdf'});
    pdfUrl = URL.createObjectURL(pdf);
    $('pdfLink').href = $('pdfDownload').href = pdfUrl;
    $('pdfOpen').hidden = useMobilePdfActions;
    const share = $('pdfShare');
    share.hidden = true;
    if (useMobilePdfActions && navigator.canShare && navigator.share) {
      const data = {files:[new File([pdf],'Spesenbeleg.pdf',{type:pdf.type})]};
      if (navigator.canShare(data)) {
        share.hidden = false;
        share.querySelector('button').onclick = async () => {
          try { await navigator.share(data); }
          catch (error) {
            if (error.name !== 'AbortError') alert('Teilen ist gerade nicht verfügbar. Verwende «PDF laden».');
          }
        };
      }
    }
    $('result').hidden = false;
    if (useMobilePdfActions) {
      $('result').scrollIntoView({block:'nearest'});
    } else if (preview && !preview.closed) {
      preview.location.replace(pdfUrl);
    } else {
      $('pdfLink').focus();
    }
  } catch (error) {
    if (preview && !preview.closed) preview.close();
    console.error(error);
    alert('Das PDF konnte nicht erstellt werden. ' + error.message);
  } finally {
    $('pdf').disabled = false;
    $('pdf').textContent = 'PDF erstellen';
  }
};
(async function start() {
  try {
    state = await storage(await db, false) ?? state;
  } catch { status('Lokales Speichern ist nicht verfügbar. Bitte Sicherungen exportieren.'); }
  render();
})();
