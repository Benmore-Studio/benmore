//go:build !cli

package main

// overlayPlaceJS places the framework's own floating elements (the consent
// banner, the feedback button, the attribution badge) where they cover no
// control of the page. It is spliced into each element's own script, so it
// must hold nothing that varies per app: those scripts are authorized by hash
// (csp_strict_scripts.go).
//
//	bmMeets(own)            measures the page's controls once and returns
//	                        meets(x, y, w, h): whether that box, grown by 8px,
//	                        touches a control own() does not claim
//	bmArea()                the visible part of the window
//	bmCorner(el, m, own)    puts el in the first free corner, m px from the
//	                        edges; bottom right when none is free
//	bmWatch(root, run)      calls run(resized) after the page changes, at most
//	                        every 200ms; returns the function that stops it
const overlayPlaceJS = `
  var BM_CONTROLS='a[href],button,input:not([type=hidden]),select,textarea,summary,label,iframe,video[controls],audio[controls],[role=button],[role=link],[role=tab],[role=menuitem],[role=checkbox],[role=switch],[role=slider],[contenteditable]:not([contenteditable=false]),[tabindex]:not([tabindex="-1"]),[onclick],#bm-feedback-btn';
  function bmArea(){
    var v=window.visualViewport,d=document.documentElement;
    // Zoomed in, the visual viewport is a part of the page: use the window.
    if(v&&v.scale<1.01)return {x:v.offsetLeft,y:v.offsetTop,w:v.width,h:v.height};
    return {x:0,y:0,w:d.clientWidth||innerWidth,h:innerHeight};
  }
  // The part of a control a person can reach: null when it is hidden, else
  // its box cut by the scrolling elements around it.
  function bmShown(el,r){
    var cs=getComputedStyle(el);
    if(cs.visibility!=='visible')return null;
    var box={left:r.left,top:r.top,right:r.right,bottom:r.bottom},pos=cs.position;
    for(var p=el.parentElement;p&&p!==document.body&&pos!=='fixed';p=p.parentElement){
      cs=getComputedStyle(p);
      if(pos==='absolute'&&cs.position==='static'&&cs.transform==='none')continue;
      if(cs.overflowX!=='visible'||cs.overflowY!=='visible'){
        var c=p.getBoundingClientRect();
        box.left=Math.max(box.left,c.left);box.top=Math.max(box.top,c.top);
        box.right=Math.min(box.right,c.right);box.bottom=Math.min(box.bottom,c.bottom);
        if(box.right-box.left<=1||box.bottom-box.top<=1)return null;
      }
      pos=cs.position;
    }
    return box;
  }
  function bmMeets(own){
    var all=document.querySelectorAll(BM_CONTROLS),boxes=[];
    if(all.length>3000)return function(x,y,w,h){
      for(var py=y-8;;py=Math.min(py+16,y+h+8)){
        for(var px=x-8;;px=Math.min(px+16,x+w+8)){
          var at=document.elementsFromPoint(px,py);
          for(var i=0;i<at.length;i++)if(at[i].matches(BM_CONTROLS)&&!own(at[i]))return true;
          if(px>=x+w+8)break;
        }
        if(py>=y+h+8)break;
      }
      return false;
    };
    for(var i=0;i<all.length;i++){
      var r=all[i].getBoundingClientRect();
      if(r.width<=1||r.height<=1||r.bottom<=0||r.right<=0||r.top>=innerHeight||r.left>=innerWidth||own(all[i]))continue;
      boxes.push({el:all[i],r:r});
    }
    return function(x,y,w,h){
      function hits(b){return b.left<x+w+8&&b.right>x-8&&b.top<y+h+8&&b.bottom>y-8;}
      for(var i=0;i<boxes.length;i++){
        var b=boxes[i];
        if(!hits(b.r))continue;
        if(b.box===undefined)b.box=bmShown(b.el,b.r);
        if(b.box&&hits(b.box))return true;
      }
      return false;
    };
  }
  function bmCorner(el,m,own){
    var w=el.offsetWidth,h=el.offsetHeight,a=bmArea(),pick=null;
    if(!w||el.matches(':hover')||el.contains(document.activeElement))return;
    var L=a.x+m,R=a.x+a.w-w-m,T=a.y+m,B=a.y+a.h-h-m,M=a.y+(a.h-h)/2;
    var spots=[[R,B],[L,B],[R,M],[R,T]];
    var meets=bmMeets(own),now=el._bmSpot||0;
    if(!meets(spots[now][0],spots[now][1],w,h))pick=now;
    for(var i=0;pick===null&&i<spots.length;i++)if(!meets(spots[i][0],spots[i][1],w,h))pick=i;
    pick=pick||0;el._bmSpot=pick;
    var s=el.style;
    s.left=pick===1?m+'px':'auto';s.right=pick===1?'auto':m+'px';
    s.top=pick===2?'calc(50% - '+h/2+'px)':pick===3?m+'px':'auto';s.bottom=pick<2?m+'px':'auto';
  }
  function bmWatch(root,run){
    var timer=0,resized=false;
    function soon(size){resized=resized||size===true;if(!timer)timer=setTimeout(function(){var r=resized;timer=0;resized=false;run(r);},200);}
    function onsize(){soon(true);}
    var mo=new MutationObserver(function(list){
      for(var i=0;i<list.length;i++)if(!root.contains(list[i].target)){soon();return;}
    });
    mo.observe(document.body,{childList:true,subtree:true,attributes:true,attributeFilter:['class','style','hidden','open']});
    addEventListener('resize',onsize);addEventListener('load',onsize);
    if(window.visualViewport)visualViewport.addEventListener('resize',onsize);
    return function(){
      clearTimeout(timer);mo.disconnect();
      removeEventListener('resize',onsize);removeEventListener('load',onsize);
      if(window.visualViewport)visualViewport.removeEventListener('resize',onsize);
    };
  }
`
