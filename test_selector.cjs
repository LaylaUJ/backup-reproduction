const fs=require("node:fs"),assert=require("node:assert/strict");
const html=fs.readFileSync("comparison.html","utf8");
const rows=Array.from(html.matchAll(/data-w="(.*?)" data-mask="(.*?)" data-cost="(.*?)">([^<]+)/g),m=>({dataset:{w:m[1],mask:m[2],cost:m[3]},textContent:m[4]}));
assert.equal(rows.length,12);
const choice={};let selected=[];
const document={getElementById:()=>choice,querySelectorAll:s=>s.startsWith("input")?selected:rows.filter(r=>s.includes('"'+r.dataset.w+'"'))};
const update=Function("document",html.split("<script>")[1].split("</script>")[0]+";return update")(document);
for(let mask=0;mask<16;mask++){
 selected=[0,1,2,3].filter(i=>mask&(1<<i)).map(value=>({value}));update();
 let expected=!mask?"Select at least":mask&1?"Full history":mask&4?"Trimmed from t1":mask===8?"Latest full only":"Required only";
 assert.equal(choice.textContent.split(expected).length,mask?3:2);
}
console.log("16 selector states passed");
