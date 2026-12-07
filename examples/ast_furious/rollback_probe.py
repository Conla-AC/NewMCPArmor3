# -*- coding: utf-8 -*-
class Shop(object):
    def __init__(self, name):
        self.name = name
        self.unit_price = 80

    def checkout(self, quantity, vip=False):
        total = self.unit_price * quantity
        if vip:
            total = total * 9 // 10
        if total >= 200:
            message = "free shipping"
        else:
            message = "standard shipping"
        return "%s | total=%d | %s" % (self.name, total, message)

shop = Shop("MCPArmor Store")
print(shop.checkout(3, True))
shop.unit_price = 50
print(shop.checkout(2, False))
