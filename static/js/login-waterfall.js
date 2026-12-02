// Q265: the sign-in pages' waterfall, ONE script for the sign-in page, the MFA challenge, the forced password change page and the Login Page card's preview.
// It is the drawing login.html always had - the same characters, 13 px columns, a step every 50 ms, the same chances and the same fall - with one difference:
// its three shades and its fade are read on every frame from CSS custom properties on the canvas (--login-rain-bright, -mid, -dim and --login-rain-fade, which
// the server writes from jen/routes/settings/branding.py login_look), so a color that changes is drawn on the next frame with no reload.
// A browser that asks for less motion (prefers-reduced-motion: reduce) gets ONE still frame and no timer.
(function () {
    'use strict';
    var CHARS = '01';
    var FONT_SIZE = 13;
    var STEP_MS = 50;
    var STILL_STEPS = 400;  // how many steps of the fall the one still frame is made of

    function start(canvas) {
        if (!canvas || !canvas.getContext) return null;
        if (canvas.jenWaterfall) return canvas.jenWaterfall;
        var ctx = canvas.getContext('2d');
        var drops = [];
        var timer = null;
        var query = window.matchMedia ? window.matchMedia('(prefers-reduced-motion: reduce)') : null;

        function shades() {
            var style = window.getComputedStyle(canvas);
            return {
                bright: style.getPropertyValue('--login-rain-bright').trim(),
                mid: style.getPropertyValue('--login-rain-mid').trim(),
                dim: style.getPropertyValue('--login-rain-dim').trim(),
                fade: style.getPropertyValue('--login-rain-fade').trim()
            };
        }

        function init() {
            canvas.width = canvas.clientWidth;
            canvas.height = canvas.clientHeight;
            var columns = Math.floor(canvas.width / FONT_SIZE);
            drops = [];
            for (var i = 0; i < columns; i++) drops.push(Math.random() * -100);
        }

        function draw(shade) {
            ctx.fillStyle = shade.fade;
            ctx.fillRect(0, 0, canvas.width, canvas.height);
            ctx.font = FONT_SIZE + 'px monospace';
            for (var i = 0; i < drops.length; i++) {
                var char = CHARS[Math.floor(Math.random() * CHARS.length)];
                var x = i * FONT_SIZE;
                var y = drops[i] * FONT_SIZE;
                // Vary brightness for depth effect
                var brightness = Math.random();
                if (brightness > 0.97) {
                    ctx.fillStyle = shade.bright;
                } else if (brightness > 0.9) {
                    ctx.fillStyle = shade.mid;
                } else {
                    ctx.fillStyle = shade.dim;
                }
                ctx.fillText(char, x, y);
                if (y > canvas.height && Math.random() > 0.975) {
                    drops[i] = 0;
                }
                drops[i] += 0.3 + Math.random() * 0.2;
            }
        }

        function still() { return !!(query && query.matches); }

        // the one still frame: the fall, stepped far enough to fill the canvas, drawn at once
        function paintStill() {
            init();
            var shade = shades();
            for (var n = 0; n < STILL_STEPS; n++) draw(shade);
        }

        function run() {
            if (timer) { window.clearInterval(timer); timer = null; }
            if (still()) { paintStill(); return; }
            init();
            timer = window.setInterval(function () {
                // a canvas that was resized, or hidden when it was measured (the preview's, behind its switch), is measured again
                if (canvas.width !== canvas.clientWidth || canvas.height !== canvas.clientHeight) init();
                draw(shades());
            }, STEP_MS);
        }

        window.addEventListener('resize', function () { if (still()) paintStill(); });
        if (query && query.addEventListener) query.addEventListener('change', run);
        run();

        canvas.jenWaterfall = {
            // for the preview: a still frame is drawn once, so a color change has to ask for it again; a moving one picks the color up by itself
            recolor: function () { if (still()) paintStill(); },
            moving: function () { return timer !== null; }
        };
        return canvas.jenWaterfall;
    }

    window.jenLoginWaterfall = start;
    var own = document.getElementById('bgCanvas');
    if (own) start(own);
})();
