import ast,json,pathlib,yaml,jsonschema,subprocess,sys
p=pathlib.Path(__file__).parent
schema=json.loads((p/'schemas/ai_bom_schema.json').read_text())
jsonschema.Draft202012Validator.check_schema(schema)
jsonschema.validate(json.loads((p/'ai_bom.json').read_text()),schema)
for f in p.glob('*.py'): ast.parse(f.read_text())
workflow=yaml.load((p/'.github/workflows/lint.yml').read_text(),Loader=yaml.BaseLoader)
assert 'jobs' in workflow and 'on' in workflow
print('Local JSON schema, Python syntax and YAML parsing: PASS',flush=True)
subprocess.run([sys.executable,str(p/'audit.py')],check=True)
