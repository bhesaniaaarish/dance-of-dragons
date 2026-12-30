"""Front ends for sem.py. Every language becomes a Python `ast` tree, so one interpreter serves all."""
import ast


def parse(text, lang, src=None):
    if lang == "c":
        import sem_c
        return sem_c.parse(src)
    if lang == "python":
        return ast.parse(text)
    import sem_brace
    return sem_brace.parse(text, lang)
