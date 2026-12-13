# ScanIT
This Is Something I Forgor To Upload :\

Please Use On Personal And Authorized Networks 

[~MarbleSec]

Requirements 
```
# Debian Based
sudo apt install -y python3-venv
python3 -m venv ~/.venvs/scanit
source ~/.venvs/scanit/bin/activate
pip install pywebview flask

# fedora
sudo dnf install -y python3-virtualenv
python3 -m venv ~/.venvs/scanit
source ~/.venvs/scanit/bin/activate
pip install pywebview flask

# gentoo
sudo emerge --ask dev-python/pip
pip install --user pywebview flask

# Arch Based
sudo pacman -S --needed base-devel git
git clone https://aur.archlinux.org/yay.git
cd yay && makepkg -si
cd ..
sudo pacman -S --needed python python-pip python-flask iproute2 nmap arp-scan fping masscan webkit2gtk-4.1 gtk3 python-gobject python-cairo
yay -S python-pywebview
yay -S netdiscover
```

How To Run?

```
python3 ScanIT.py
```
