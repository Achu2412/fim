=== File Integrity Checker ===
1. Init (create baseline)
2. Check (detect tampering)
3. Exit
Enter choice: 1
Enter directory: C:\Users\ganih\Desktop\pp
Enter baseline file name: baseline.txt
Baseline saved: 2 files, Merkle root = c02741e48133283b

=== File Integrity Checker ===
1. Init (create baseline)
2. Check (detect tampering)
3. Exit
Enter choice: 2
Enter directory: C:\Users\ganih\Desktop\pp
Enter baseline file name: baseline.txt
Baseline root: c02741e48133283b
Current root: c02741e48133283b
RESULT: All 2 files intact.

=== File Integrity Checker ===
1. Init (create baseline)
2. Check (detect tampering)
3. Exit
Enter choice: 2
Enter directory: C:\Users\ganih\Desktop\pp
Enter baseline file name: baseline.txt
Baseline root: c02741e48133283b
Current root: a06a1e3a83eb5458
ALERT: Unauthorized changes detected!
 [NEW] C:\Users\ganih\Desktop\pp/b.txt
 [MODIFIED] C:\Users\ganih\Desktop\pp/c.txt
 [DELETED] C:\Users\ganih\Desktop\pp/h.txt
Total issues: 3