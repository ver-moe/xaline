export WIN_IP=$(cat /etc/resolv.conf | grep nameserver | awk '{print $2}')

wrk -t12 -c5000 -d30s http://$WIN_IP:8080/

hey -n 10000 -c 10000 http://$WIN_IP:8080/

slowhttptest -c 10000 -H -g -o slow_test -i 5 -r 2000 -t GET -u http://$WIN_IP:8080/ -x 24 -p 3