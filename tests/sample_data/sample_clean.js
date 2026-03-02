// Clean JavaScript with no security findings
(function () {
    'use strict';

    function add(a, b) {
        return a + b;
    }

    function multiply(a, b) {
        return a * b;
    }

    var result = add(2, 3);
    var product = multiply(4, 5);

    if (result > 0) {
        var message = 'Calculation complete';
    }
})();
