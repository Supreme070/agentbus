# Reads main.txt then prs.txt (RB lines); prints a markdown matrix.
function code(h,p,l,n){ if(n=="") return "n/a"; if(h==n) return "H"; if(l==n) return "L"; if(p==n) return "P"; return sprintf("%dH/%dP/%dL",h,p,l) }
FNR==1 { file++ }
/^RB\|/ {
  split($0,a,"|"); f=a[2]; c=a[3]
  if (!(f in seenf)) { seenf[f]=1; forder[++nf]=f }
  if (!(c in seenc)) { seenc[c]=1; corder[++nc]=c }
  if (a[4]=="n/a") v="n/a"; else v=code(a[4],a[5],a[6],a[8])
  r[file,f,c]=v
}
END {
  printf "| Format |"; for(j=1;j<=nc;j++) printf " %s |", corder[j]; print ""
  printf "|---|"; for(j=1;j<=nc;j++) printf "---|"; print ""
  for(i=1;i<=nf;i++){ f=forder[i]; printf "| %s |", f
    for(j=1;j<=nc;j++){ c=corder[j]; m=r[1,f,c]; p=r[2,f,c]; if(m==p) printf " %s |", m; else printf " **%s→%s** |", m, p }
    print "" }
}
