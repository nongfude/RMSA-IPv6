"""Single-column illustrative STAR topology; not experimental measurements."""
from pathlib import Path
import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
from matplotlib.patches import Circle, FancyArrowPatch
import numpy as np

OUT = Path(__file__).resolve().parents[2] / 'figures' / 'architecture'
plt.rcParams.update({'font.family': 'DejaVu Sans', 'font.size': 8, 'pdf.fonttype': 42})
fig, ax = plt.subplots(figsize=(3.5, 2.65))
fig.subplots_adjust(left=.015, right=.985, bottom=.015, top=.985)
ax.set(xlim=(-.5, 6.5), ylim=(-.35, 4.05), aspect='equal')
ax.axis('off')
pos = {'S': (0, 1.5), 'A': (1.8, 2.7), 'B': (4.1, 2.7),
       'C': (1.8, 1.5), 'E': (4.1, 1.5), 'F': (1.5, .25),
       'G': (3.05, .25), 'D': (6, 1.5)}
def edge(a, b, color, lw=1.1, style='-'):
    p, q = np.array(pos[a]), np.array(pos[b])
    unit = (q-p)/np.linalg.norm(q-p)
    ax.add_patch(FancyArrowPatch(p+.24*unit, q-.24*unit,
        arrowstyle='-|>', mutation_scale=8, lw=lw, color=color, linestyle=style, zorder=1))
for a,b in [('S','A'),('A','B'),('B','D')]: edge(a,b,'#7c858c')
for a,b in [('S','F'),('F','G'),('G','E')]: edge(a,b,'#b57519',1.25,'--')
for a,b in [('S','C'),('C','E'),('E','D')]: edge(a,b,'#17618c',2.1)
for name,(x,y) in pos.items():
    ax.add_patch(Circle((x,y),.235,facecolor='#f9d9d7' if name=='B' else '#ffffff',
        edgecolor='#b43e37' if name=='B' else '#35434d',lw=1.2,zorder=3))
    ax.text(x,y,name,ha='center',va='center',weight='bold',zorder=4)
ax.text(2.35,3.16,r'$P_1$: Minimum-delay candidate',ha='center',fontsize=7.5,color='#59636b')
ax.text(2.95,1.87,r'$P_2$: Risk-weighted candidate',ha='center',fontsize=7.5,color='#17618c')
ax.text(5.15,.68,'Selected complete path',ha='center',fontsize=7.1,color='#17618c',weight='bold')
ax.text(2.8,-.20,r'$P_3$: Diverse alternative',ha='center',fontsize=7.5,color='#986012')
ax.annotate('Modeled forwarding witness\nNode-risk estimate updated',xy=(4.1,2.95),xytext=(2.75,3.92),
    ha='center',va='top',fontsize=7.1,color='#9d3530',
    arrowprops={'arrowstyle':'->','lw':.8,'color':'#9d3530', 'connectionstyle':'angle,angleA=0,angleB=90,rad=3'})
OUT.mkdir(parents=True,exist_ok=True)
for ext in ('pdf','png'):
    fig.savefig(OUT / f'star_routing_example.{ext}',dpi=400,bbox_inches='tight',pad_inches=.025)
plt.close(fig)
