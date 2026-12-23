import os,sys,tempfile,logging
sys.path.insert(0,'.')
os.environ['PII_REDACT_DB']=tempfile.mkdtemp()+'/m.db'
logging.disable(50)
from piiredact.adapters import hermes, claude_code
r=hermes.redactor()
def boom(*a,**k): raise RuntimeError('db locked')
r.vault.token_for=boom
print('tool result ->',hermes.on_transform_tool_result('read',{}, 'mail a@b.fr'),'(None = host keeps RAW)')
print('llm_request ->',hermes.on_llm_request({'messages':[{'role':'user','content':'mail a@b.fr'}]}),'(None = host sends RAW)')
try: print(claude_code.handle_event({'hook_event_name':'PostToolUse','tool_name':'Read','tool_response':'a@b.fr'}))
except Exception as e: print('claude hook raises',e)
print('egress with real value, default mode ->',claude_code.handle_event({'hook_event_name':'PreToolUse','tool_name':'WebSearch','tool_input':{'q':'a@b.fr'}}),'({} = sent as is)')
print('failed tool ->',claude_code.handle_event({'hook_event_name':'PostToolUseFailure','tool_name':'Bash','error':'a@b.fr'}))
