"""
Business Logic Vulnerability Tests

Tests for flaws in application logic that can be exploited:
- Price manipulation
- Race conditions
- Workflow bypass
- Integer overflow/underflow
- Coupon/discount abuse
"""
import pytest
import threading
import time


class TestPriceManipulation:
    """Tests for price and payment manipulation"""

    def test_negative_quantity(self, api, valid_user):
        """
        Test: Adding negative quantities to cart
        Vulnerability: Might result in refund or credit
        """
        token = api.login(valid_user['username'], valid_user['password'])
        if not token:
            pytest.skip("Cannot login")

        headers = {'Authorization': f'Bearer {token}'}

        # Try negative quantity
        response = api.post('/api/cart/items', json={
            'productId': '1',
            'quantity': -5
        }, headers=headers)

        if response.status_code in [200, 201]:
            cart = api.get('/api/cart', headers=headers).json()
            total = cart.get('total', 0)

            if total < 0:
                pytest.fail("VULNERABLE: Negative quantity results in negative total")

    def test_zero_price_manipulation(self, api, valid_user):
        """
        Test: Attempting to set item price to zero
        """
        token = api.login(valid_user['username'], valid_user['password'])
        if not token:
            pytest.skip("Cannot login")

        headers = {'Authorization': f'Bearer {token}', 'Content-Type': 'application/json'}

        # Try to add item with custom price
        response = api.post('/api/cart/items', json={
            'productId': '1',
            'quantity': 1,
            'price': 0
        }, headers=headers)

        if response.status_code in [200, 201]:
            cart = api.get('/api/cart', headers=headers).json()
            items = cart.get('items', [])

            for item in items:
                if item.get('price', 1) == 0:
                    pytest.fail("VULNERABLE: Zero price accepted")

    def test_decimal_precision_attack(self, api, valid_user):
        """
        Test: Decimal precision manipulation
        Vulnerability: Rounding errors accumulating to significant amounts
        """
        token = api.login(valid_user['username'], valid_user['password'])
        if not token:
            pytest.skip("Cannot login")

        headers = {'Authorization': f'Bearer {token}'}

        # Try quantity with many decimal places
        response = api.post('/api/cart/items', json={
            'productId': '1',
            'quantity': 0.000001
        }, headers=headers)

        if response.status_code in [200, 201]:
            cart = api.get('/api/cart', headers=headers).json()
            total = cart.get('total', 0)

            if total == 0 and len(cart.get('items', [])) > 0:
                pytest.fail("VULNERABLE: Decimal precision allows free items")

    def test_currency_manipulation(self, api, valid_user):
        """
        Test: Currency code manipulation
        """
        token = api.login(valid_user['username'], valid_user['password'])
        if not token:
            pytest.skip("Cannot login")

        headers = {'Authorization': f'Bearer {token}'}

        # Try different currency codes
        currencies = ['XXX', 'TEST', '', None]

        for currency in currencies:
            response = api.post('/api/orders', json={
                'currency': currency
            }, headers=headers)

            if response.status_code == 201:
                order = response.json()
                if order.get('currency') == currency:
                    pytest.fail(f"VULNERABLE: Invalid currency '{currency}' accepted")


class TestRaceConditions:
    """Tests for race condition vulnerabilities"""

    def test_race_condition_coupon(self, api, valid_user):
        """
        Test: Race condition in coupon redemption
        Vulnerability: Same coupon used multiple times
        """
        token = api.login(valid_user['username'], valid_user['password'])
        if not token:
            pytest.skip("Cannot login")

        headers = {'Authorization': f'Bearer {token}'}
        results = []
        coupon_code = 'ONETIME50'

        def apply_coupon():
            response = api.post('/api/cart/coupon', json={
                'code': coupon_code
            }, headers=headers)
            results.append(response.status_code)

        # Try to apply same coupon concurrently
        threads = [threading.Thread(target=apply_coupon) for _ in range(5)]

        for t in threads:
            t.start()

        for t in threads:
            t.join()

        # Count successful applications
        success_count = results.count(200)

        if success_count > 1:
            pytest.fail(f"VULNERABLE: Race condition - coupon applied {success_count} times")

    def test_race_condition_balance(self, api, valid_user):
        """
        Test: Race condition in balance/wallet operations
        """
        token = api.login(valid_user['username'], valid_user['password'])
        if not token:
            pytest.skip("Cannot login")

        headers = {'Authorization': f'Bearer {token}'}
        results = []

        def withdraw():
            response = api.post('/api/wallet/withdraw', json={
                'amount': 100
            }, headers=headers)
            results.append(response.status_code)

        # Try concurrent withdrawals
        threads = [threading.Thread(target=withdraw) for _ in range(10)]

        for t in threads:
            t.start()

        for t in threads:
            t.join()

        success_count = results.count(200)

        # If more withdrawals succeeded than should be possible
        if success_count > 1:
            # Check final balance
            balance_resp = api.get('/api/wallet', headers=headers)
            if balance_resp.status_code == 200:
                balance = balance_resp.json().get('balance', 0)
                if balance < 0:
                    pytest.fail("VULNERABLE: Race condition caused negative balance")


class TestWorkflowBypass:
    """Tests for workflow and state machine bypass"""

    def test_skip_payment_step(self, api, valid_user):
        """
        Test: Skip payment step in checkout
        """
        token = api.login(valid_user['username'], valid_user['password'])
        if not token:
            pytest.skip("Cannot login")

        headers = {'Authorization': f'Bearer {token}'}

        # Add item to cart
        api.post('/api/cart/items', json={
            'productId': '1',
            'quantity': 1
        }, headers=headers)

        # Try to complete order without payment
        response = api.post('/api/orders/complete', json={
            'skipPayment': True
        }, headers=headers)

        if response.status_code in [200, 201]:
            order = response.json()
            if order.get('status') == 'completed':
                pytest.fail("VULNERABLE: Order completed without payment")

    def test_order_status_manipulation(self, api, valid_user):
        """
        Test: Directly change order status
        """
        token = api.login(valid_user['username'], valid_user['password'])
        if not token:
            pytest.skip("Cannot login")

        headers = {'Authorization': f'Bearer {token}'}

        # Try to change order status directly
        response = api.put('/api/orders/1', json={
            'status': 'completed'
        }, headers=headers)

        if response.status_code == 200:
            order = api.get('/api/orders/1', headers=headers).json()
            if order.get('status') == 'completed':
                pytest.fail("VULNERABLE: Order status directly manipulable")

    def test_reuse_completed_order(self, api, valid_user):
        """
        Test: Replay or reuse a completed order
        """
        token = api.login(valid_user['username'], valid_user['password'])
        if not token:
            pytest.skip("Cannot login")

        headers = {'Authorization': f'Bearer {token}'}

        # Try to re-process an existing order
        response = api.post('/api/orders/1/process', headers=headers)

        if response.status_code == 200:
            pytest.fail("VULNERABLE: Completed order can be reprocessed")


class TestIntegerOverflow:
    """Tests for integer overflow/underflow"""

    def test_quantity_overflow(self, api, valid_user):
        """
        Test: Integer overflow in quantity
        """
        token = api.login(valid_user['username'], valid_user['password'])
        if not token:
            pytest.skip("Cannot login")

        headers = {'Authorization': f'Bearer {token}'}

        # Try maximum integer + 1
        overflow_values = [
            2147483648,  # INT_MAX + 1
            9999999999999999,
            -2147483649,  # INT_MIN - 1
        ]

        for value in overflow_values:
            response = api.post('/api/cart/items', json={
                'productId': '1',
                'quantity': value
            }, headers=headers)

            if response.status_code in [200, 201]:
                cart = api.get('/api/cart', headers=headers).json()
                items = cart.get('items', [])

                for item in items:
                    qty = item.get('quantity', 0)
                    if qty < 0 or qty > 1000000:
                        pytest.fail(f"VULNERABLE: Integer overflow with {value}")

    def test_price_overflow(self, api, valid_user):
        """
        Test: Integer overflow in price calculations
        """
        token = api.login(valid_user['username'], valid_user['password'])
        if not token:
            pytest.skip("Cannot login")

        headers = {'Authorization': f'Bearer {token}'}

        # Add expensive item with high quantity
        response = api.post('/api/cart/items', json={
            'productId': '1',
            'quantity': 999999999
        }, headers=headers)

        if response.status_code in [200, 201]:
            cart = api.get('/api/cart', headers=headers).json()
            total = cart.get('total', 0)

            if total < 0:
                pytest.fail("VULNERABLE: Price overflow caused negative total")


class TestDiscountAbuse:
    """Tests for discount and coupon abuse"""

    def test_stacking_incompatible_discounts(self, api, valid_user):
        """
        Test: Stack discounts that shouldn't be stackable
        """
        token = api.login(valid_user['username'], valid_user['password'])
        if not token:
            pytest.skip("Cannot login")

        headers = {'Authorization': f'Bearer {token}'}

        # Apply multiple discounts
        discounts = ['SAVE10', 'SAVE20', 'HALFOFF', 'FREESHIP']

        for discount in discounts:
            api.post('/api/cart/coupon', json={'code': discount}, headers=headers)

        cart = api.get('/api/cart', headers=headers).json()
        discount_total = cart.get('discount', 0)

        # If total discount > 100%, that's a problem
        subtotal = cart.get('subtotal', 100)
        if discount_total > subtotal:
            pytest.fail("VULNERABLE: Discount stacking exceeds 100%")

    def test_expired_coupon(self, api, valid_user):
        """
        Test: Using expired coupons
        """
        token = api.login(valid_user['username'], valid_user['password'])
        if not token:
            pytest.skip("Cannot login")

        headers = {'Authorization': f'Bearer {token}'}

        # Try obviously expired coupon
        response = api.post('/api/cart/coupon', json={
            'code': 'EXPIRED2020'
        }, headers=headers)

        if response.status_code == 200:
            cart = api.get('/api/cart', headers=headers).json()
            if cart.get('discount', 0) > 0:
                pytest.fail("VULNERABLE: Expired coupon accepted")

    def test_coupon_for_different_user(self, api, valid_user):
        """
        Test: Using another user's personal coupon
        """
        token = api.login(valid_user['username'], valid_user['password'])
        if not token:
            pytest.skip("Cannot login")

        headers = {'Authorization': f'Bearer {token}'}

        # Try coupon meant for specific user
        response = api.post('/api/cart/coupon', json={
            'code': 'ADMIN_VIP_DISCOUNT'
        }, headers=headers)

        if response.status_code == 200:
            cart = api.get('/api/cart', headers=headers).json()
            if cart.get('discount', 0) > 0:
                pytest.fail("VULNERABLE: Used another user's personal coupon")
