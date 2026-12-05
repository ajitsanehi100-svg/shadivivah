const profiles=[
 {name:'Ananya Sharma',age:27,city:'Mumbai',gender:'bride',education:'MBA · Marketing',work:'Marketing professional',language:'Hindi',emoji:'👩🏻',tone:'',verified:true},
 {name:'Rohan Deshmukh',age:30,city:'Pune',gender:'groom',education:'B.Tech · Engineering',work:'Software engineer',language:'Marathi',emoji:'👨🏻',tone:'p2',verified:true},
 {name:'Ishita Banerjee',age:26,city:'Kolkata',gender:'bride',education:'M.A. · Literature',work:'Teacher',language:'Bengali',emoji:'👩🏽',tone:'p3',verified:false},
 {name:'Arjun Reddy',age:29,city:'Bengaluru',gender:'groom',education:'M.Tech · IT',work:'Product manager',language:'Telugu',emoji:'👨🏽',tone:'p4',verified:true},
 {name:'Meera Iyer',age:28,city:'Chennai',gender:'bride',education:'CA · Finance',work:'Chartered accountant',language:'Tamil',emoji:'👩🏽‍🦱',tone:'p5',verified:true},
 {name:'Dev Patel',age:31,city:'Ahmedabad',gender:'groom',education:'B.Com · Business',work:'Entrepreneur',language:'Gujarati',emoji:'👨🏽‍🦱',tone:'p6',verified:false}
];
const $=s=>document.querySelector(s);
let showAll=false;
window.currentMember=null;

function render(){
 const min=+$('#ageMin').value,max=+$('#ageMax').value,gender=$('#looking').value,city=$('#location').value;
 let list=profiles.filter(p=>p.age>=min&&p.age<=max&&(gender==='all'||p.gender===gender)&&(city==='all'||p.city===city));
 if(!showAll)list=list.slice(0,3);
 $('#profileGrid').innerHTML=list.length?list.map(p=>`<article class="profile-card"><div class="profile-photo ${p.tone}"><span>${p.emoji}</span>${p.verified?'<span class="verified">✓ Sample profile</span>':''}</div><div class="profile-info"><h3>${p.name}</h3><div class="profile-meta">${p.age} years · ${p.city}<br>${p.education}<br>${p.work}</div><div class="tags"><span class="tag">${p.language}</span><span class="tag">${p.gender==='bride'?'Bride':'Groom'}</span></div><div class="profile-actions"><button class="btn btn-primary interest" data-name="${p.name}">Send interest ♡</button><button class="btn btn-outline" data-profile="${p.name}">View profile</button></div></div></article>`).join(''):'<p>No sample profiles match these filters. Try changing your search.</p>';
 document.querySelectorAll('.interest').forEach(b=>b.onclick=()=>{if(!window.currentMember){openLogin();return;}alert('These are sample profiles. Real interest requests will be available after the member-profile API is implemented.');});
 document.querySelectorAll('[data-profile]').forEach(b=>b.onclick=()=>alert('This is a sample profile. Live member profiles are not connected yet.'));
}
$('#searchBtn').onclick=()=>{showAll=true;render()};
$('#moreBtn').onclick=()=>{showAll=true;render();$('#moreBtn').hidden=true};
$('#resetBtn').onclick=()=>{$('#looking').value='all';$('#ageMin').value='21';$('#ageMax').value='35';$('#location').value='all';showAll=false;$('#moreBtn').hidden=false;render()};

const profileDialog=$('#profileDialog');
function openRegister(){profileDialog.showModal();}
['#joinBtn','#heroJoin','#ctaJoin'].forEach(s=>$(s).onclick=openRegister);

function openLogin(){
 let dialog=$('#loginDialog');
 if(!dialog){
  dialog=document.createElement('dialog');
  dialog.id='loginDialog';
  dialog.innerHTML=`<form method="dialog" class="dialog-card" id="loginForm"><button class="close" type="button" aria-label="Close">×</button><span class="eyebrow">WELCOME BACK</span><h2>Login to Jeevan Saathi</h2><p class="dialog-sub">Use the email and password you registered with.</p><div class="form-grid"><label class="full">Email address<input name="email" type="email" autocomplete="username" required></label><label class="full">Password<input name="password" type="password" autocomplete="current-password" required minlength="8"></label></div><button class="btn btn-primary btn-large full" type="submit">Login</button><p class="form-note" id="loginMessage" aria-live="polite"></p><p class="form-note">New here? <a href="#" id="switchRegister">Create a free profile</a></p></form>`;
  document.body.appendChild(dialog);
  dialog.querySelector('.close').onclick=()=>dialog.close();
  dialog.querySelector('#switchRegister').onclick=e=>{e.preventDefault();dialog.close();openRegister();};
  dialog.querySelector('#loginForm').addEventListener('submit',async e=>{
   e.preventDefault();
   const form=e.currentTarget,button=form.querySelector('button[type="submit"]'),message=form.querySelector('#loginMessage');
   button.disabled=true;message.textContent='Signing in…';
   try{
    const response=await fetch('/api/login',{method:'POST',headers:{'Content-Type':'application/json'},credentials:'same-origin',body:JSON.stringify({email:form.email.value.trim(),password:form.password.value})});
    const result=await response.json();
    if(!response.ok)throw new Error(result.error||'Login failed');
    window.location.assign('/welcome');
   }catch(error){message.textContent=error.message;button.disabled=false;}
  });
 }
 dialog.showModal();
}
$('#loginBtn').onclick=openLogin;

// Existing Cloudflare Worker registration API integration.
$('#profileForm').addEventListener('submit',async e=>{
 e.preventDefault();
 const form=e.currentTarget,button=form.querySelector('button[type="submit"]'),message=$('#formMessage');
 const dob=new Date(form.dob.value+'T00:00:00');
 const age=(Date.now()-dob.getTime())/31557600000;
 if(!Number.isFinite(age)||age<18){message.textContent='Registration is available only to adults aged 18 or above.';return;}
 const password=form.password.value;
 if(password.length<8){message.textContent='Password must contain at least 8 characters.';return;}
 button.disabled=true;message.textContent='Creating your secure account…';
 try{
  const response=await fetch('/api/register',{method:'POST',headers:{'Content-Type':'application/json'},credentials:'same-origin',body:JSON.stringify({full_name:form.name.value.trim(),email:form.email.value.trim(),password})});
  const result=await response.json();
  if(!response.ok)throw new Error(result.error||'Registration failed');
  message.textContent='Account created. Opening your member area…';
  window.location.assign('/welcome');
 }catch(error){message.textContent=error.message;button.disabled=false;}
});

fetch('/api/me',{credentials:'same-origin'}).then(r=>r.ok?r.json():null).then(data=>{
 if(data&&data.user){window.currentMember=data.user;$('#loginBtn').textContent='My account';$('#loginBtn').onclick=()=>window.location.assign('/welcome');}
}).catch(()=>{});

const translations={hi:{discover:'प्रोफ़ाइल खोजें',how:'कैसे काम करता है',safety:'सुरक्षा'},bn:{discover:'প্রোফাইল খুঁজুন',how:'যেভাবে কাজ করে',safety:'নিরাপত্তা'},mr:{discover:'प्रोफाइल शोधा',how:'कसे कार्य करते',safety:'सुरक्षा'},ta:{discover:'சுயவிவரங்களைக் கண்டறியுங்கள்',how:'எப்படி செயல்படுகிறது',safety:'பாதுகாப்பு'},te:{discover:'ప్రొఫైల్‌లను కనుగొనండి',how:'ఇది ఎలా పనిచేస్తుంది',safety:'భద్రత'},gu:{discover:'પ્રોફાઇલ શોધો',how:'કેવી રીતે કાર્ય કરે છે',safety:'સુરક્ષા'},pa:{discover:'ਪ੍ਰੋਫ਼ਾਈਲ ਲੱਭੋ',how:'ਇਹ ਕਿਵੇਂ ਕੰਮ ਕਰਦਾ ਹੈ',safety:'ਸੁਰੱਖਿਆ'},kn:{discover:'ಪ್ರೊಫೈಲ್‌ಗಳನ್ನು ಹುಡುಕಿ',how:'ಇದು ಹೇಗೆ ಕೆಲಸ ಮಾಡುತ್ತದೆ',safety:'ಸುರಕ್ಷತೆ'},ml:{discover:'പ്രൊഫൈലുകൾ കണ്ടെത്തുക',how:'ഇത് എങ്ങനെ പ്രവർത്തിക്കുന്നു',safety:'സുരക്ഷ'},or:{discover:'ପ୍ରୋଫାଇଲ୍ ଖୋଜନ୍ତୁ',how:'ଏହା କିପରି କାମ କରେ',safety:'ସୁରକ୍ଷା'},as:{discover:'প্ৰফাইল বিচাৰক',how:'ই কেনেকৈ কাম কৰে',safety:'সুৰক্ষা'},ur:{discover:'پروفائل تلاش کریں',how:'یہ کیسے کام کرتا ہے',safety:'حفاظت'}};
$('#language').onchange=e=>{const t=translations[e.target.value]||{};document.querySelectorAll('[data-i18n]').forEach(el=>{const key=el.dataset.i18n;el.textContent=t[key]||({discover:'Discover',how:'How it works',safety:'Safety'}[key])})};
$('#menuBtn').onclick=()=>{const nav=document.querySelector('.topbar nav');nav.style.display=nav.style.display==='flex'?'none':'flex';};
$('#year').textContent=new Date().getFullYear();
render();
if('serviceWorker'in navigator)window.addEventListener('load',()=>navigator.serviceWorker.register('/sw.js').catch(()=>{}));
