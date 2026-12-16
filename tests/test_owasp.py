from engine.owasp import rangkum_owasp


def test_sepuluh_kategori_dan_tidak_mengklaim_aman():
    hasil = rangkum_owasp([])
    assert [h["kode"] for h in hasil] == [f"A{i:02d}" for i in range(1, 11)]
    assert all(h["status"].startswith("Belum") for h in hasil)


def test_temuan_injeksi_masuk_a05():
    cats = [{"temuan_lain": [{"cwe": "CWE-89", "severity": "HIGH", "detail": "SQLi"}]}]
    assert rangkum_owasp(cats)[4]["temuan"] == ["SQLi"]
