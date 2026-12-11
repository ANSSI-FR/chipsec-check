# Make sure dbx-fill works out-of-the-box
export KEY=/efi/mkosi.key
export CRT=/efi/mkosi.crt
# Disable kernel logs in the console
dmesg --console-off

echo "# fwaudit status"
fwaudit status
