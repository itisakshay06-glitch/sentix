import os
import tempfile
import unittest

import numpy as np

from sentix.graph.real import graph_from_windows, load_binetflow, stack_graphs, window_graph, windows

HEADER = ("SrcAddr,DstAddr,Proto,Sport,Dport,State,sTos,dTos,SrcWin,DstWin,sHops,dHops,StartTime,LastTime,"
          "sTtl,dTtl,TcpRtt,SynAck,AckDat,SrcPkts,DstPkts,SrcBytes,DstBytes,SAppBytes,DAppBytes,Dur,TotPkts,"
          "TotBytes,Load,Rate,SrcRate,DstRate,Label")


def row(src, dst, t, label="flow=Background", state="CON", dport="80", pkts="3", byt="500"):
    f = [src, dst, "tcp", "1234", dport, state] + ["0"] * 6 + [t, t] + ["0"] * 11 + ["0", pkts, byt, "0", "0", "0", "0", label]   # ..., Dur, TotPkts, TotBytes, Load..DstRate, Label
    assert len(f) == 33, len(f)
    return ",".join(f)


def write(lines):
    p = os.path.join(tempfile.mkdtemp(), "x.binetflow")
    with open(p, "w", encoding="utf-8") as fh:
        fh.write(HEADER + "\n" + "\n".join(lines) + "\n")
    return p


class LoaderTests(unittest.TestCase):
    def test_parses_valid_rows_and_marks_botnet_sources(self):
        p = write([row("147.32.84.165", "1.2.3.4", "2011/08/16 13:52:03.5", "flow=From-Botnet-V1-TCP"),
                   row("147.32.1.1", "5.6.7.8", "2011/08/16 13:52:04.1")])
        rows = load_binetflow(p)
        self.assertEqual(len(rows), 2)
        self.assertTrue(rows[0][2])
        self.assertFalse(rows[1][2])

    def test_bad_rows_are_skipped_not_trusted(self):
        p = write([row("not-an-ip", "1.2.3.4", "2011/08/16 13:52:03"),
                   row("1.1.1.1", "2.2.2.2", "garbage-time"),
                   row("1.1.1.1; calc", "2.2.2.2", "2011/08/16 13:52:03"),
                   "too,few,columns",
                   row("1.1.1.1", "2.2.2.2", "2011/08/16 13:52:03", dport="0x0303", byt="-5")])
        rows = load_binetflow(p)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0][1][2], 0x0303)           # hex port parsed
        self.assertEqual(rows[0][1][3], 0)                # negative byte count clamped

    def test_missing_columns_raise(self):
        p = os.path.join(tempfile.mkdtemp(), "bad.csv")
        with open(p, "w") as fh:
            fh.write("a,b,c\n1,2,3\n")
        with self.assertRaises(ValueError):
            load_binetflow(p)

    def test_reset_and_request_states_count_as_rejected(self):
        p = write([row("1.1.1.1", "2.2.2.2", "2011/08/16 13:52:03", state="RST"),
                   row("1.1.1.1", "2.2.2.2", "2011/08/16 13:52:04", state="CON")])
        rows = load_binetflow(p)
        self.assertTrue(rows[0][1][5])
        self.assertFalse(rows[1][1][5])


class WindowTests(unittest.TestCase):
    def make(self):
        lines = []
        for i in range(6):                                  # 6 minutes, one infected host talking out every minute
            ts = f"2011/08/16 13:5{i}:10"
            lines.append(row("147.32.84.165", f"9.9.9.{i}", ts, "flow=From-Botnet-V1-TCP", dport="443"))
            lines.append(row("147.32.1.1", f"8.8.8.{i}", ts))
            lines.append(row("147.32.2.2", f"8.8.4.{i}", ts))
        return load_binetflow(write(lines))

    def test_windows_are_consecutive_minutes(self):
        self.assertEqual(len(windows(self.make(), 60)), 6)

    def test_only_the_infected_internal_host_is_labelled_and_scored(self):
        g = window_graph(windows(self.make(), 60)[0])
        scored = [n for n, m in zip(g.nodes, g.ext_mask) if m]
        self.assertTrue(all(n.startswith("147.32.") for n in scored))
        pos = [n for n, y, m in zip(g.nodes, g.y, g.ext_mask) if y == 1 and m]
        self.assertEqual(pos, ["147.32.84.165"])

    def test_stacked_graph_is_block_diagonal_and_consistent(self):
        wins = windows(self.make(), 60)
        g = graph_from_windows(wins)
        singles = [window_graph(w) for w in wins]
        self.assertEqual(g.X.shape[0], sum(s.X.shape[0] for s in singles))
        self.assertEqual(g.A.shape[0], g.X.shape[0])
        self.assertEqual(int(g.y[g.ext_mask].sum()), 6)
        sums = np.asarray(g.A.sum(axis=1)).ravel()
        self.assertTrue(np.all(np.isclose(sums, 1) | (sums == 0)))   # rows stay normalised

    def test_no_edges_cross_windows(self):
        wins = windows(self.make(), 60)
        g = graph_from_windows(wins)
        sizes = np.cumsum([0] + [window_graph(w).X.shape[0] for w in wins])
        coo = g.A.tocoo()
        block = np.searchsorted(sizes, coo.row, side="right")
        block_c = np.searchsorted(sizes, coo.col, side="right")
        self.assertTrue(np.array_equal(block, block_c))

    def test_empty_input(self):
        self.assertEqual(windows([], 60), [])
        with self.assertRaises(ValueError):
            stack_graphs([])


if __name__ == "__main__":
    unittest.main()
