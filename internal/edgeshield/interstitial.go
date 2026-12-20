package edgeshield

import (
	"fmt"
	"strings"
)

func escapeJSString(s string) string {
	r := strings.NewReplacer(
		"\\", "\\\\",
		`"`, `\"`,
		"<", `\u003c`,
		">", `\u003e`,
		"\n", "",
		"\r", "",
	)
	return r.Replace(s)
}

func sanitizeCSPNonce(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" || len(raw) > 128 {
		return ""
	}
	var b strings.Builder
	b.Grow(len(raw))
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
			c == '+' || c == '/' || c == '=' || c == '_' || c == '-' {
			b.WriteByte(c)
		}
	}
	return b.String()
}

// RenderInterstitialHTML builds a tiny, zero-external-domain, paper-ink HTML PoW interstitial
// with Web Crypto SHA-256 and pure-JS fallback (works on both HTTPS and non-HTTPS dev origins).
// An optional CSP nonce may be passed as the final variadic argument.
func RenderInterstitialHTML(token, nonce string, difficulty int, passEndpoint, acceptLang string, cspNonce ...string) string {
	diff := ClampDifficulty(difficulty)
	if strings.TrimSpace(passEndpoint) == "" {
		passEndpoint = "/_wy_edge/pass"
	}
	isZH := strings.Contains(strings.ToLower(acceptLang), "zh")

	nonceAttr := ""
	if len(cspNonce) > 0 {
		if cleanNonce := sanitizeCSPNonce(cspNonce[0]); cleanNonce != "" {
			nonceAttr = ` nonce="` + cleanNonce + `"`
		}
	}

	title := "Security Verification · WordYeah Edge Shield"
	heading := "Verifying your connection"
	desc := "Edge protection is running a brief background check before opening this page."
	statusInit := "Computing proof of work..."
	statusVerify := "Verifying clearance..."
	statusDone := "Verified. Redirecting..."
	statusFail := "Verification failed. Please retry."
	statusTimeout := "Verification timed out. Please retry."
	statusCookie := "Please enable cookies to continue / 请启用浏览器 Cookie 后重试"
	retryLabel := "Retry"
	noscriptMsg := "JavaScript is required to complete this security check."
	langAttr := "en"

	if isZH {
		langAttr = "zh-CN"
		title = "安全连接核验 · 无言边缘盾"
		heading = "正在核验当前连接"
		desc = "边缘防护正在后台完成轻量安全核验，完成后将自动进入页面。"
		statusInit = "正在完成浏览器安全计算..."
		statusVerify = "正在签发通行凭证..."
		statusDone = "核验通过，正在进入页面..."
		statusFail = "核验未通过，请点击重试。"
		statusTimeout = "核验超时，请点击重试。"
		retryLabel = "重试"
		noscriptMsg = "当前页面需要启用 JavaScript 以完成安全核验。"
	}

	return fmt.Sprintf(`<!doctype html>
<html lang="%s"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="robots" content="noindex,nofollow">
<meta name="wordyeah-edgeshield" content="1">
<title>%s</title>
<style%s>
:root{color-scheme:light dark}
body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,"PingFang SC",sans-serif;background:#f7f7f5;color:#1c1c1a}
.card{max-width:400px;width:90%%;padding:28px 26px;border-radius:12px;background:#fff;border:1px solid #e5e5e0;box-shadow:0 2px 10px rgba(0,0,0,.04);text-align:center}
h1{margin:0 0 8px;font-size:17px;font-weight:500;letter-spacing:-.01em}
p{margin:0 0 18px;font-size:13.5px;color:#575752;line-height:1.55}
.bar{height:5px;background:#ecece7;border-radius:999px;overflow:hidden}
.fill{height:100%%;width:18%%;background:#1c1c1a;transition:width .2s ease}
.st{margin-top:12px;font-size:12px;color:#6f6f68}
.rb{display:none;margin-top:14px;padding:7px 16px;font-size:12.5px;font-family:inherit;color:#fff;background:#1c1c1a;border:0;border-radius:7px;cursor:pointer}
.ft{margin-top:18px;font-size:11px;color:#9a9a92}
@media(prefers-color-scheme:dark){body{background:#181817;color:#eeeeea}.card{background:#22211f;border-color:#343330}.p,p{color:#a8a8a0}.bar{background:#343330}.fill{background:#e5e5df}.st{color:#b4b4ac}.rb{background:#e5e5df;color:#181817}}
</style></head><body>
<main class="card" data-wordyeah-edgeshield="1" role="status" aria-live="polite">
<h1>%s</h1>
<p>%s</p>
<div class="bar"><div class="fill" id="f"></div></div>
<div class="st" id="s">%s</div>
<button type="button" class="rb" id="rb">%s</button>
<noscript><p>%s</p></noscript>
<div class="ft">WordYeah Edge Shield</div>
</main>
<script%s>(async function(){
var T="%s",N="%s",D=%d,U="%s";
var f=document.getElementById("f"),s=document.getElementById("s"),rb=document.getElementById("rb");
var COOKIE_MSG="%s",RL_KEY="wy_edge_rl",RL_MAX=2,RL_WIN=30000,SOLVE_TIMEOUT=90000;
function showRetry(msg){s.textContent=msg;rb.style.display="inline-block";}
rb.onclick=function(){try{sessionStorage.removeItem(RL_KEY);}catch(_){}window.location.reload();};
function canReload(){
try{
var now=Date.now(),raw=sessionStorage.getItem(RL_KEY),c=0,t=now;
if(raw){var parts=raw.split(":");c=parseInt(parts[0],10)||0;t=parseInt(parts[1],10)||now;if(now-t>RL_WIN){c=0;t=now;}}
if(c>=RL_MAX){return false;}
sessionStorage.setItem(RL_KEY,(c+1)+":"+t);
return true;
}catch(_){return navigator.cookieEnabled!==false;}
}
if(navigator.cookieEnabled===false){showRetry(COOKIE_MSG);return;}
var enc=new TextEncoder(),prefix="0".repeat(D),n=0,batch=64;
function sha256Fallback(str){
var b=enc.encode(str),l=b.length,m=new Uint8Array(((l+9+63)>>6)<<6);
m.set(b);m[l]=128;var v=new DataView(m.buffer);v.setUint32(m.length-4,l*8,false);
var K=[1116352408,1899447441,3049323471,3921009573,961987163,1508970993,2453635748,2870763221,3624381080,310598401,607225278,1426881987,1925078388,2162078206,2614888103,3248222580,3835390401,4022224774,264347078,604807628,770255983,1249150122,1555081692,1996064986,2554220882,2821834349,2952996808,3210313671,3336571891,3584528711,113926993,338241895,666307205,773529912,1294757372,1396182291,1695183700,1986661051,2177026350,2456956037,2730485921,2820302411,3259730800,3345764771,3516065817,3600352804,4094571909,275423344,430227734,506948616,659060556,883997877,958139571,1322822218,1537002063,1747873779,1955562222,2024104815,2227730452,2361852424,2428436474,2756734187,3204031479,3329325298];
var H=[1779033703,3144134277,1013904242,2773480762,1359893119,2600822924,528734635,1541459225],W=new Int32Array(64);
function rr(x,r){return(x>>>r)|(x<<(32-r));}
for(var o=0;o<m.length;o+=64){
for(var i=0;i<16;i++)W[i]=v.getInt32(o+i*4,false);
for(var i=16;i<64;i++){var s0=rr(W[i-15],7)^rr(W[i-15],18)^(W[i-15]>>>3),s1=rr(W[i-2],17)^rr(W[i-2],19)^(W[i-2]>>>10);W[i]=(W[i-16]+s0+W[i-7]+s1)|0;}
var a=H[0],b2=H[1],c=H[2],d=H[3],e=H[4],f2=H[5],g=H[6],h=H[7];
for(var i=0;i<64;i++){var S1=rr(e,6)^rr(e,11)^rr(e,25),ch=(e&f2)^((~e)&g),t1=(h+S1+ch+K[i]+W[i])|0,S0=rr(a,2)^rr(a,13)^rr(a,22),mj=(a&b2)^(a&c)^(b2&c),t2=(S0+mj)|0;h=g;g=f2;f2=e;e=(d+t1)|0;d=c;c=b2;b2=a;a=(t1+t2)|0;}
H[0]=(H[0]+a)|0;H[1]=(H[1]+b2)|0;H[2]=(H[2]+c)|0;H[3]=(H[3]+d)|0;H[4]=(H[4]+e)|0;H[5]=(H[5]+f2)|0;H[6]=(H[6]+g)|0;H[7]=(H[7]+h)|0;
}
return H.map(function(x){return(x>>>0).toString(16).padStart(8,"0");}).join("");
}
function toHex(buf){var a=new Uint8Array(buf),h="";for(var i=0;i<a.length;i++)h+=a[i].toString(16).padStart(2,"0");return h;}
async function solve(){
var useSubtle=!!(window.crypto&&window.crypto.subtle),deadline=Date.now()+SOLVE_TIMEOUT;
while(true){
if(Date.now()>deadline){throw new Error("timeout");}
if(useSubtle){
var jobs=[];for(var i=0;i<batch;i++){var c=n+i;jobs.push(crypto.subtle.digest("SHA-256",enc.encode(N+":"+c)).then(toHex));}
var res=await Promise.all(jobs);
for(var j=0;j<res.length;j++){if(res[j].startsWith(prefix))return n+j;}
}else{
for(var i=0;i<batch;i++){if(sha256Fallback(N+":"+(n+i)).startsWith(prefix))return n+i;}
await new Promise(function(r){setTimeout(r,0);});
}
n+=batch;if(n%%1024===0){f.style.width=Math.min(85,18+Math.floor(n/1024))+"%%";}
}}
try{
var sol=await solve();
f.style.width="92%%";s.textContent="%s";
var r=await fetch(U,{method:"POST",credentials:"same-origin",headers:{"Content-Type":"application/x-www-form-urlencoded"},body:"token="+encodeURIComponent(T)+"&solution="+encodeURIComponent(String(sol))});
if(r.ok){
f.style.width="100%%";
if(canReload()){s.textContent="%s";window.location.reload();}
else{showRetry(COOKIE_MSG);}
}else{showRetry("%s");}
}catch(e){showRetry(e&&e.message==="timeout"?"%s":"%s");}
})();</script></body></html>`,
		langAttr, title, nonceAttr, heading, desc, statusInit, retryLabel, noscriptMsg, nonceAttr,
		escapeJSString(token), escapeJSString(nonce), diff, escapeJSString(passEndpoint),
		escapeJSString(statusCookie),
		escapeJSString(statusVerify), escapeJSString(statusDone), escapeJSString(statusFail),
		escapeJSString(statusTimeout), escapeJSString(statusFail),
	)
}
