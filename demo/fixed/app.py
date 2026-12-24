def total(prices, discount=0):
    return round(sum(prices) * (1 - discount), 2)


if __name__ == "__main__":
    print(total([12.5, 7.5], 0.1))
