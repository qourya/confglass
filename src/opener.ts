import { mount } from 'svelte';
import App from './lib/Shell.svelte';
import './theme.css';

mount(App, { target: document.getElementById('opener')! });
