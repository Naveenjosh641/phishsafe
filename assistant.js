function speak(text){
    let speech = new SpeechSynthesisUtterance(text);
    speech.rate = 1;
    speech.pitch = 1;
    speech.volume = 1;
    window.speechSynthesis.speak(speech);
}

window.onload = function(){
    speak("Welcome to PhishSafe AI. Your intelligent cybersecurity assistant is ready.");
}