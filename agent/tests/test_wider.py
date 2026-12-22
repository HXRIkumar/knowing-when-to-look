import sys, pathlib
sys.path[:0] = [str(pathlib.Path(__file__).parents[1])]
import pandas as pd, wider as W
def test_early_reports_leave_and_new_attacks_are_marked(tmp_path, monkeypatch):
    f = tmp_path / 'w.csv'; pd.DataFrame(dict(cve=list('abcd'), days=[1, 2, 90, 91])).to_csv(f, index=False); monkeypatch.setattr(W, 'FILE', f)
    Q = W.relabel(pd.DataFrame(dict(cve=list('abcde'), y=[1, 1, 0, 0, 0]))).set_index('cve'); assert 'a' not in Q.index and Q.y.to_dict() == dict(b=1, c=1, d=0, e=0) and Q.new.to_dict() == dict(b=False, c=True, d=False, e=False)
