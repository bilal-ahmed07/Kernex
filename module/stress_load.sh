#!/bin/bash
for i in $(seq 1 200); do
    sudo insmod kernex.ko || { echo "insmod failed at cycle $i"; exit 1; }
    sudo ./test_ioctl > /dev/null 2>&1
    sudo rmmod kernex   || { echo "rmmod failed at cycle $i"; exit 1; }
done
echo "200 cycles finished"
