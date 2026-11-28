#!/usr/bin/env python3
"""Run focused, offline ABIT-ORCH-10 regressions and emit a machine-readable receipt."""
from __future__ import annotations
import compileall, importlib, io, json, pathlib, subprocess, sys, unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
TESTS = ROOT / 'backend' / 'tests'
OUT = ROOT / 'deployment' / 'abitdot-only-continuation-20261123' / 'test-results.json'

MODULES = [
    'test_agentic_dot_only_router',
    'test_agentic_execution_fence',
    'test_automation_cli_retirement',
    'test_chatgpt_relay_linux_config',
    'test_developer_api',
    'test_agentic_bound_dispatch_context',
    'test_agentic_relay_scope',
    'test_agentic_it_execution',
    'test_agentic_erp_channel',
    'test_agentic_erp_runtime',
    'test_agentic_governed_task_read',
    'test_agentic_it_recovery_proofs',
    'test_agentic_start_recovery',
    'test_agentic_start_recovery_diagnostics',
    'test_original_delivery_continuation',
    'test_delivery_control_recovery',
]

def run_suite(name, suite):
    stream = io.StringIO()
    result = unittest.TextTestRunner(stream=stream, verbosity=0).run(suite)
    return {
        'name': name,
        'status': 'PASS' if result.wasSuccessful() else 'FAIL',
        'tests_run': result.testsRun,
        'failures': len(result.failures),
        'errors': len(result.errors),
        'skipped': len(result.skipped),
        'output_tail': stream.getvalue()[-1800:],
    }

sys.path.insert(0, str(TESTS))
results=[]
for name in MODULES:
    try:
        module=importlib.import_module(name)
    except ModuleNotFoundError as exc:
        results.append({'name':name,'status':'NOT_RUN','reason':'module unavailable: '+str(exc.name)})
        continue
    suite=unittest.defaultTestLoader.loadTestsFromModule(module)
    results.append(run_suite(name,suite))

# The three highest-value end-to-end Dot lifecycle regressions are selected explicitly.
try:
    m=importlib.import_module('test_agentic_executor_flow')
    names=(
      'test_developer_then_separate_qa_pass_with_real_artifact_bytes_and_receipt',
      'test_parallel_duplicate_execute_and_reconciliation_never_repeat_model',
      'test_real_dot_adapter_requires_enforced_scope_before_any_run_or_erp_start',
    )
    suite=unittest.TestSuite(getattr(m.ExecutorFlow,n)() for n in names)
    results.append(run_suite('test_agentic_executor_flow:selected',suite))
except Exception as exc:
    results.append({'name':'test_agentic_executor_flow:selected','status':'NOT_RUN','reason':type(exc).__name__+': '+str(exc)[:300]})

# All gateway-session tests except the host-dependent bwrap network-namespace test.
try:
    m=importlib.import_module('test_agentic_gateway_sessions')
    names=unittest.defaultTestLoader.getTestCaseNames(m.Gateway)
    excluded='test_actual_test_namespace_denies_host_files_network_and_git_mutation'
    suite=unittest.TestSuite(m.Gateway(n) for n in names if n != excluded)
    results.append(run_suite('test_agentic_gateway_sessions:without_host_namespace_probe',suite))
    results.append({'name':'test_agentic_gateway_sessions:'+excluded,'status':'BLOCKED',
                    'reason':'Host sandbox cannot configure loopback in unprivileged bwrap namespace; CAP_NET_ADMIN/AppArmor user-namespace policy. No host privilege was broadened.'})
except Exception as exc:
    results.append({'name':'test_agentic_gateway_sessions','status':'NOT_RUN','reason':type(exc).__name__+': '+str(exc)[:300]})

changed=[
 'backend/open_webui/routers/agentic_governance.py','backend/open_webui/routers/chatgpt_relay.py',
 'backend/open_webui/routers/automations.py','backend/open_webui/routers/erp_task_controls.py',
 'backend/open_webui/utils/agentic_execution_router.py','backend/open_webui/utils/agentic_execution_fence.py',
 'backend/open_webui/utils/agentic_executor.py','backend/open_webui/utils/agentic_gateway_sessions.py',
 'backend/open_webui/utils/agentic_recovery.py','backend/open_webui/utils/agentic_gateway_contracts.py',
 'backend/open_webui/utils/agentic_gateway_operations.py','backend/open_webui/utils/automations.py',
 'backend/open_webui/utils/chat.py','backend/open_webui/utils/models.py',
 'backend/open_webui/utils/erp_task_resolution.py','backend/open_webui/utils/erp_task_runtime.py',
 'backend/open_webui/utils/developer_api.py','backend/open_webui/utils/chatgpt_project_access.py',
 'backend/open_webui/utils/erp_dot_execution.py',
]
compile_errors=[]
for rel in changed:
 p=ROOT/rel
 if p.is_file() and not compileall.compile_file(str(p),quiet=1): compile_errors.append(rel)
results.append({'name':'python_compile','status':'FAIL' if compile_errors else 'PASS','errors':compile_errors})

diff=subprocess.run(['git','diff','--check'],cwd=ROOT,text=True,capture_output=True)
results.append({'name':'git_diff_check','status':'PASS' if diff.returncode==0 else 'FAIL','output':(diff.stdout+diff.stderr)[-1200:]})

summary={'continuation_id':'ABIT-ORCH-10','results':results,
         'passed':sum(x['status']=='PASS' for x in results),
         'failed':sum(x['status']=='FAIL' for x in results),
         'blocked':sum(x['status']=='BLOCKED' for x in results),
         'not_run':sum(x['status']=='NOT_RUN' for x in results),
         'deployment_accepted':False,
         'note':'A PASS is offline test evidence only; it does not prove live Dot URL binding, authenticated positive scope, operator recovery, production deployment or autonomous ERP delivery.'}
OUT.parent.mkdir(parents=True,exist_ok=True)
OUT.write_text(json.dumps(summary,indent=2,sort_keys=True)+'\n')
print(json.dumps({k:summary[k] for k in ('passed','failed','blocked','not_run','deployment_accepted')},sort_keys=True))
for x in results: print(x['status'],x['name'],x.get('tests_run',''),x.get('reason',''))
sys.exit(1 if summary['failed'] else 0)
