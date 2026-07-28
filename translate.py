import re

with open('README.md', 'r') as f:
    content = f.read()

# I need to translate all the russian text from README.md into english
# The russian version starts from <summary><b>🇷🇺 Русская Версия</b></summary>
