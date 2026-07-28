import re

with open('app.py', 'r') as f:
    content = f.read()

content = content.replace('yield ": heartbeat\\n\\n"', 'yield "data: {\\"type\\": \\"ping\\"}\\n\\n"')

with open('app.py', 'w') as f:
    f.write(content)
