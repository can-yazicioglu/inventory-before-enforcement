# The paper

LaTeX sources of the paper and of its supplementary material. The text is in `sections/` and `supp/` and does not
depend on a journal class. `main.tex` wraps it in the Elsevier class (`elsarticle`), `supplement.tex` in the
standard article class.

| Path | Content |
|---|---|
| `main.tex`, `supplement.tex` | The two documents |
| `preamble.tex` | Packages and macros shared by both |
| `sections/` | Sections of the paper |
| `supp/` | Sections of the supplementary material |
| `refs.bib` | References |
| `make_tables.py` | Writes `generated/` from the stored result tables |
| `generated/` | `numbers.tex` and the tables `tab_*.tex`. Never edited by hand |

## Where the numbers come from

No result is typed into the text. A sentence cites a key, for example `\ibe{m.unsw.svc.gtc.a}`, and
`make_tables.py` writes the value of every cited key into `generated/numbers.tex`, together with the stored table,
the row and the column it was read from. The stored tables are the CSV files under
[`../tables/public`](../tables/public), which the analysis writes (see [`../../analysis`](../../analysis)).
The script uses the Python standard library only, reads the values as exact decimals and rounds half up.

```
python3 make_tables.py            # write generated/
python3 make_tables.py --check    # fail if generated/ is not what the script writes now (run by the tests)
python3 make_tables.py --list     # every number the text may cite, with its value and source
```

After a change of the stored tables or of the text, run the script again and commit `generated/` with the change.

## Building

Requires a TeX distribution with `elsarticle` (TeX Live: `texlive-publishers`, `texlive-latex-extra`,
`texlive-science`) and `latexmk`. The paper refers to tables and sections of the supplement by label, so the
supplement is built first.

```
python3 make_tables.py
latexmk -pdf supplement.tex
latexmk -pdf main.tex
texcount -1 -sum -inc main.tex    # word count
```

The figures are read from [`../figures`](../figures).
