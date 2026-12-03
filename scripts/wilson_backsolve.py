# For each reported "p ± hw" find integer (k, n) with k/n rounding to p and Wilson 95% half-width rounding to hw.
from math import sqrt
z=1.959964
def wil(k,n):
    p=k/n; d=1+z*z/n; return (z*sqrt(p*(1-p)/n+z*z/(4*n*n))/d)*100
cases={"CLI grad TD 94.4±6.6":(94.4,6.6),"CLI grad LT 64.8±12.3":(64.8,12.3),"CLI grad ens 48.1±12.9":(48.1,12.9),
"CLI grad GPT-5.2 51.9±12.8":(51.9,12.8),"Flask grad TD 79.7±7.2":(79.7,7.2),"Flask grad LT 44.1±8.8":(44.1,8.8),
"Flask grad ens 46.6±8.9":(46.6,8.9),"Flask grad GPT-5.2 0.0±1.6":(0.0,1.6),"Flask pos GPT-5.2 0.0±13.9":(0.0,13.9),"CLI pos GPT-5.2 31.2±15.3":(31.2,15.3)}
for name,(p,hw) in cases.items():
    hits=[(k,n) for n in range(5,700) for k in range(n+1) if abs(100*k/n-p)<0.05+1e-9 and abs(wil(k,n)-hw)<0.05+1e-9]
    print(f"{name:32s} -> {hits[:6]}")
