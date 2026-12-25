# How to publish the archives and current source
The public repository MDT-PQC/mdt-pqc already contains a README and four verified standalone 3.x snapshots. This bundle is a staging folder to upload to that repository (it has not been automatically uploaded).
1. Extract this ZIP on your computer.
2. Open https://github.com/MDT-PQC/mdt-pqc and choose Add file > Upload files.
3. Drag folders archives and current, and README.md, from the extracted folder into the upload area. The README is an intentional update of the repository's existing README. Do not upload the enclosing ZIP instead if you want individual files visible. Alternatively use an authorized GitHub connection or git to commit these files. Preserve folder names.
4. Verify that archives/ contains seven ZIP files and SHA256SUMS.txt, current/ contains package.json, source, test and docs, and the four existing standalone files remain. Use commit message "Archive historical versions and publish v3.3.0 modular research source".
5. Do not assign a license until the author has decided. All releases are experimental. Do not use sensitive data. 
The archived ZIPs are byte-for-byte originals (including their historic warnings/older limitations); current is an extracted copy of the 3.3.0 package. Original ZIPs have been checked for archive integrity and common credential patterns; that is not an exhaustive security review.
