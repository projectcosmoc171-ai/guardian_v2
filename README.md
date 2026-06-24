COMMANDS:
unzip guardian_v2.zip
cd guardian
sudo apt update && sudo apt install -y build-essential
make linux
sudo ./build/guardian_linux full
