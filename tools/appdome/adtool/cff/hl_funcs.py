import sys, json, idapro
idapro.open_database(sys.argv[1], True)
import ida_auto, idautils, ida_funcs
ida_auto.auto_wait()
json.dump([[f, ida_funcs.get_func(f).end_ea] for f in idautils.Functions()], open(sys.argv[2],"w"))
idapro.close_database(True)
