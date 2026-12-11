import sys, os, json, idapro
path, cfgp, out = sys.argv[1], sys.argv[2], sys.argv[3]
addrs=[int(a,16) for a in sys.argv[4:]]
idapro.open_database(path, True)
import ida_auto, ida_hexrays
ida_auto.auto_wait()
os.environ["ADCFG"]=cfgp
exec(open(os.path.join(os.path.dirname(cfgp),"ida_apply.py")).read())
ida_hexrays.init_hexrays_plugin()
res={}
for a in addrs:
    try: res[hex(a)]=str(ida_hexrays.decompile(a))
    except Exception as e: res[hex(a)]="ERR "+str(e)
json.dump(res,open(out,"w"),indent=1)
idapro.close_database(True)
