# Copyright (C) 2026 Interpretica Unipessoal Lda
tests = [ 'ack_error_codes', 'client_cap', 'scan_caps', 'report_walks', 'hld_empty', 'scan_report_count', 'chirp_flags', 'sync_m1', 'he_caps', 'short_tlvs', 'pref_walks', 'encap_dpp' ]
foreach test : tests
    test_exe = test
    test_c = test + '.c'
    package_tests_c += [ test_c ]
    executable(test_exe, test_c, install: true, install_dir: package_dir,
               dependencies: test_deps)
endforeach
install_data(['package.xml'], install_dir: package_dir)
